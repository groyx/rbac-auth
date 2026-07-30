"""Поведение эндпоинтов: 401 против 403, свои объекты против всех."""

from sqlalchemy import select

from rbac.models import AccessRule, BusinessElement, Role
from tests.helpers import (
    ADMIN,
    GUEST,
    MANAGER,
    USER,
    USER_ID,
    bearer,
    login,
    make_harness,
)


async def test_no_token_is_401_and_wrong_role_is_403():
    """Различие 401 и 403, ради которого вся эта машинерия и существует."""
    h = await make_harness()
    try:
        anonymous = await h.client.get("/products")
        assert anonymous.status_code == 401

        guest = await login(h.client, GUEST)
        allowed = await h.client.get("/products", headers=bearer(guest))
        assert allowed.status_code == 200

        forbidden = await h.client.post(
            "/products", json={"name": "Свой товар"}, headers=bearer(guest)
        )
        assert forbidden.status_code == 403
    finally:
        await h.aclose()


async def test_own_scope_hides_other_peoples_objects():
    h = await make_harness()
    try:
        token = await login(h.client, USER)
        response = await h.client.get("/orders", headers=bearer(token))
        assert response.status_code == 200
        owners = {row["owner_id"] for row in response.json()}
        assert owners == {USER_ID}, "у роли user на заказы только своё"
    finally:
        await h.aclose()


async def test_all_scope_shows_everything():
    h = await make_harness()
    try:
        token = await login(h.client, MANAGER)
        response = await h.client.get("/orders", headers=bearer(token))
        assert response.status_code == 200
        assert len({row["owner_id"] for row in response.json()}) > 1
    finally:
        await h.aclose()


async def test_touching_someone_elses_object_is_403_not_404():
    h = await make_harness()
    try:
        token = await login(h.client, USER)
        # Заказ 2 принадлежит гостю.
        response = await h.client.patch(
            "/orders/2", json={"name": "Переписал чужое"}, headers=bearer(token)
        )
        assert response.status_code == 403
    finally:
        await h.aclose()


async def test_created_object_belongs_to_its_author():
    h = await make_harness()
    try:
        token = await login(h.client, USER)
        created = await h.client.post(
            "/products", json={"name": "Свой товар"}, headers=bearer(token)
        )
        assert created.status_code == 201, created.text
        assert created.json()["owner_id"] == USER_ID

        obj_id = created.json()["id"]
        renamed = await h.client.patch(
            f"/products/{obj_id}", json={"name": "И правлю сам"}, headers=bearer(token)
        )
        assert renamed.status_code == 200
    finally:
        await h.aclose()


async def test_users_listing_respects_scope():
    h = await make_harness()
    try:
        as_user = await login(h.client, USER)
        mine = await h.client.get("/users", headers=bearer(as_user))
        assert mine.status_code == 200
        assert [row["id"] for row in mine.json()] == [USER_ID]

        as_manager = await login(h.client, MANAGER)
        every = await h.client.get("/users", headers=bearer(as_manager))
        assert every.status_code == 200
        assert len(every.json()) >= 4

        as_guest = await login(h.client, GUEST)
        denied = await h.client.get("/users", headers=bearer(as_guest))
        assert denied.status_code == 403
    finally:
        await h.aclose()


async def test_rules_api_is_open_to_admin_only():
    h = await make_harness()
    try:
        as_admin = await login(h.client, ADMIN)
        assert (await h.client.get("/admin/rules", headers=bearer(as_admin))).status_code == 200

        as_manager = await login(h.client, MANAGER)
        assert (await h.client.get("/admin/rules", headers=bearer(as_manager))).status_code == 403

        assert (await h.client.get("/admin/rules")).status_code == 401
    finally:
        await h.aclose()


async def test_admin_without_rule_on_access_rules_loses_the_rules_api():
    """Проверка идёт через таблицу, а не через сравнение роли со строкой."""
    h = await make_harness()
    try:
        token = await login(h.client, ADMIN)
        assert (await h.client.get("/admin/rules", headers=bearer(token))).status_code == 200

        async with h.factory() as db:
            role = (
                await db.execute(select(Role).where(Role.name == "admin"))
            ).scalar_one()
            element = (
                await db.execute(
                    select(BusinessElement).where(BusinessElement.name == "access_rules")
                )
            ).scalar_one()
            rule = (
                await db.execute(
                    select(AccessRule).where(
                        AccessRule.role_id == role.id,
                        AccessRule.element_id == element.id,
                    )
                )
            ).scalar_one()
            await db.delete(rule)
            await db.commit()

        assert (await h.client.get("/admin/rules", headers=bearer(token))).status_code == 403
    finally:
        await h.aclose()


async def test_admin_can_grant_a_missing_permission():
    h = await make_harness()
    try:
        token = await login(h.client, ADMIN)

        guest_token = await login(h.client, GUEST)
        assert (await h.client.get("/orders", headers=bearer(guest_token))).status_code == 403

        roles = (await h.client.get("/admin/roles", headers=bearer(token))).json()
        elements = (await h.client.get("/admin/elements", headers=bearer(token))).json()
        guest_role = next(row["id"] for row in roles if row["name"] == "guest")
        orders = next(row["id"] for row in elements if row["name"] == "orders")

        created = await h.client.post(
            "/admin/rules",
            json={
                "role_id": guest_role,
                "element_id": orders,
                "read_permission": True,
                "read_all_permission": True,
            },
            headers=bearer(token),
        )
        assert created.status_code == 201, created.text

        assert (await h.client.get("/orders", headers=bearer(guest_token))).status_code == 200
    finally:
        await h.aclose()


async def test_duplicate_rule_is_rejected():
    h = await make_harness()
    try:
        token = await login(h.client, ADMIN)
        roles = (await h.client.get("/admin/roles", headers=bearer(token))).json()
        elements = (await h.client.get("/admin/elements", headers=bearer(token))).json()
        admin_role = next(row["id"] for row in roles if row["name"] == "admin")
        users_element = next(row["id"] for row in elements if row["name"] == "users")

        response = await h.client.post(
            "/admin/rules",
            json={"role_id": admin_role, "element_id": users_element},
            headers=bearer(token),
        )
        assert response.status_code == 409
    finally:
        await h.aclose()


async def test_partial_grant_on_access_rules_is_not_full_control():
    """Права «только свои» на безвладельческий объект это отказ, а не всё сразу.

    Иначе более узкая настройка флагов даёт больше прав, чем называет: роль
    прочитала бы всю матрицу и отобрала доступ у самого админа.
    """
    h = await make_harness()
    try:
        admin = await login(h.client, ADMIN)
        roles = (await h.client.get("/admin/roles", headers=bearer(admin))).json()
        elements = (await h.client.get("/admin/elements", headers=bearer(admin))).json()
        manager_role = next(r["id"] for r in roles if r["name"] == "manager")
        access_rules = next(e["id"] for e in elements if e["name"] == "access_rules")

        created = await h.client.post(
            "/admin/rules",
            json={
                "role_id": manager_role,
                "element_id": access_rules,
                "read_permission": True,
                "update_permission": True,
                "delete_permission": True,
            },
            headers=bearer(admin),
        )
        assert created.status_code == 201, created.text

        manager = await login(h.client, MANAGER)
        assert (await h.client.get("/admin/rules", headers=bearer(manager))).status_code == 403
        assert (
            await h.client.patch(
                "/admin/rules/1", json={"create_permission": True}, headers=bearer(manager)
            )
        ).status_code == 403
        assert (
            await h.client.delete("/admin/rules/1", headers=bearer(manager))
        ).status_code == 403

        # Админ ничего не потерял.
        assert (await h.client.get("/admin/rules", headers=bearer(admin))).status_code == 200
    finally:
        await h.aclose()


async def test_role_in_use_cannot_be_deleted():
    """Занятую роль сносить нельзя: на Postgres это 500, на SQLite битые данные."""
    h = await make_harness()
    try:
        admin = await login(h.client, ADMIN)
        roles = (await h.client.get("/admin/roles", headers=bearer(admin))).json()
        manager_role = next(r["id"] for r in roles if r["name"] == "manager")

        response = await h.client.delete(
            f"/admin/roles/{manager_role}", headers=bearer(admin)
        )
        assert response.status_code == 409, response.text

        # Роль и её правила на месте, доступ не изменился.
        async with h.factory() as db:
            assert await db.get(Role, manager_role) is not None
            orphans = (
                await db.execute(
                    select(AccessRule).where(AccessRule.role_id == manager_role)
                )
            ).scalars().all()
            assert len(orphans) == 4
    finally:
        await h.aclose()


async def test_free_role_is_deleted_together_with_its_rules():
    h = await make_harness()
    try:
        admin = await login(h.client, ADMIN)
        created = await h.client.post(
            "/admin/roles",
            json={"name": "auditor", "description": "Временная роль"},
            headers=bearer(admin),
        )
        assert created.status_code == 201
        role_id = created.json()["id"]

        elements = (await h.client.get("/admin/elements", headers=bearer(admin))).json()
        products = next(e["id"] for e in elements if e["name"] == "products")
        rule = await h.client.post(
            "/admin/rules",
            json={"role_id": role_id, "element_id": products, "read_all_permission": True},
            headers=bearer(admin),
        )
        assert rule.status_code == 201

        removed = await h.client.delete(f"/admin/roles/{role_id}", headers=bearer(admin))
        assert removed.status_code == 204

        async with h.factory() as db:
            left = (
                await db.execute(select(AccessRule).where(AccessRule.role_id == role_id))
            ).scalars().all()
            assert left == [], "правила удалённой роли не должны переживать её"
    finally:
        await h.aclose()


async def test_revoking_a_permission_takes_effect_at_once():
    h = await make_harness()
    try:
        admin_token = await login(h.client, ADMIN)
        guest_token = await login(h.client, GUEST)
        assert (await h.client.get("/products", headers=bearer(guest_token))).status_code == 200

        rules = (await h.client.get("/admin/rules", headers=bearer(admin_token))).json()
        roles = (await h.client.get("/admin/roles", headers=bearer(admin_token))).json()
        elements = (await h.client.get("/admin/elements", headers=bearer(admin_token))).json()
        guest_role = next(row["id"] for row in roles if row["name"] == "guest")
        products = next(row["id"] for row in elements if row["name"] == "products")
        rule = next(
            row
            for row in rules
            if row["role_id"] == guest_role and row["element_id"] == products
        )

        patched = await h.client.patch(
            f"/admin/rules/{rule['id']}",
            json={"read_permission": False, "read_all_permission": False},
            headers=bearer(admin_token),
        )
        assert patched.status_code == 200, patched.text

        assert (await h.client.get("/products", headers=bearer(guest_token))).status_code == 403
    finally:
        await h.aclose()
