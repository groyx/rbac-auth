"""Движок правил: что именно возвращает resolve и почему."""

import pytest
from sqlalchemy import select

from rbac.models import AccessRule, BusinessElement, Role
from rbac.permissions import Access, resolve
from rbac.seed import LETTERS, flags
from tests.helpers import make_harness


async def role_id(factory, name: str) -> int:
    async with factory() as db:
        return (await db.execute(select(Role).where(Role.name == name))).scalar_one().id


@pytest.mark.parametrize(
    "role,element,action,expected",
    [
        # админу можно всё и над всеми объектами
        ("admin", "users", "read", "all"),
        ("admin", "access_rules", "update", "all"),
        # менеджер видит всех, но правилами не управляет
        ("manager", "users", "read", "all"),
        ("manager", "access_rules", "read", "none"),
        # у пользователя на учётки только свои
        ("user", "users", "read", "own"),
        ("user", "users", "update", "own"),
        # каталог пользователь видит целиком, а правит только своё
        ("user", "products", "read", "all"),
        ("user", "products", "update", "own"),
        # у создания области нет: разрешено значит разрешено
        ("user", "products", "create", "all"),
        # гостю каталог только на чтение
        ("guest", "products", "read", "all"),
        ("guest", "products", "create", "none"),
        # строки нет вовсе
        ("guest", "orders", "read", "none"),
        ("guest", "users", "read", "none"),
    ],
)
async def test_matrix_resolves_as_declared(role, element, action, expected):
    h = await make_harness()
    try:
        rid = await role_id(h.factory, role)
        async with h.factory() as db:
            assert await resolve(db, rid, element, action) == expected
    finally:
        await h.aclose()


async def test_missing_rule_row_means_deny_not_allow():
    """Умолчание запрещающее: иначе новый элемент открывается всем ролям сразу."""
    h = await make_harness()
    try:
        async with h.factory() as db:
            db.add(BusinessElement(name="invoices", description="Счета"))
            await db.commit()

        rid = await role_id(h.factory, "admin")
        async with h.factory() as db:
            assert await resolve(db, rid, "invoices", "read") == "none"
    finally:
        await h.aclose()


async def test_all_flag_wins_over_own_flag():
    h = await make_harness()
    try:
        rid = await role_id(h.factory, "guest")
        async with h.factory() as db:
            element = (
                await db.execute(
                    select(BusinessElement).where(BusinessElement.name == "orders")
                )
            ).scalar_one()
            db.add(
                AccessRule(
                    role_id=rid,
                    element_id=element.id,
                    read_permission=True,
                    read_all_permission=True,
                )
            )
            await db.commit()

        async with h.factory() as db:
            assert await resolve(db, rid, "orders", "read") == "all"
    finally:
        await h.aclose()


def test_flags_parser_covers_every_column():
    assert flags("rRcuUdD") == {column: True for column in LETTERS.values()}
    assert flags("") == {column: False for column in LETTERS.values()}
    assert flags("r")["read_permission"] is True
    assert flags("r")["read_all_permission"] is False


def test_own_scope_compares_owner_with_current_user():
    class FakeUser:
        id = 7

    own = Access(user=FakeUser(), element="orders", action="read", scope="own")
    everything = Access(user=FakeUser(), element="orders", action="read", scope="all")

    assert own.owns(7) is True
    assert own.owns(8) is False
    assert own.owns(None) is False
    assert everything.owns(8) is True
    assert everything.sees_everything is True
