"""Тестовые данные.

Матрица прав задана таблицей, а не последовательностью insert-ов: так её видно
целиком и она читается тем же взглядом, что и раздел README. Каждая буква это
один флаг в `access_roles_rules`.

Отсутствие пары (роль, элемент) в таблице означает отсутствие строки в базе, то
есть полный запрет. Это не забывчивость, а способ показать, что умолчание
именно запрещающее.
"""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from rbac.identity import hash_password
from rbac.models import AccessRule, BusinessElement, Role, User

ROLES = [
    ("admin", "Полный доступ, включая управление правилами"),
    ("manager", "Видит все объекты, правит каталог и заказы"),
    ("user", "Работает со своими объектами"),
    ("guest", "Только чтение каталога"),
]

ELEMENTS = [
    ("users", "Учётные записи"),
    ("products", "Товары"),
    ("stores", "Магазины"),
    ("orders", "Заказы"),
    ("access_rules", "Правила доступа"),
]

# r = read (свои)    R = read_all (все)
# c = create
# u = update (свои)  U = update_all (все)
# d = delete (свои)  D = delete_all (все)
LETTERS = {
    "r": "read_permission",
    "R": "read_all_permission",
    "c": "create_permission",
    "u": "update_permission",
    "U": "update_all_permission",
    "d": "delete_permission",
    "D": "delete_all_permission",
}

MATRIX: dict[str, dict[str, str]] = {
    "admin": {
        "users": "rRcuUdD",
        "products": "rRcuUdD",
        "stores": "rRcuUdD",
        "orders": "rRcuUdD",
        "access_rules": "rRcuUdD",
    },
    "manager": {
        "users": "rR",
        "products": "rRcuU",
        "stores": "rRuU",
        "orders": "rRuU",
    },
    "user": {
        "users": "rud",
        "products": "rRcud",
        "stores": "rR",
        "orders": "rcud",
    },
    "guest": {
        "products": "rR",
        "stores": "rR",
    },
}

# Пароли открытым текстом только здесь и только для демо-стенда: под каждой
# ролью надо уметь зайти сразу, не заводя учётки руками, иначе разницу в
# доступе не на чем посмотреть.
DEMO_USERS = [
    ("Администратов", "Артём", "Петрович", "admin@example.com", "Admin123!", "admin"),
    ("Менеджеров", "Мария", "Ивановна", "manager@example.com", "Manager123!", "manager"),
    ("Пользователев", "Пётр", "Сергеевич", "user@example.com", "User123!", "user"),
    ("Гостев", "Глеб", "", "guest@example.com", "Guest123!", "guest"),
]


def flags(letters: str) -> dict[str, bool]:
    return {column: letter in letters for letter, column in LETTERS.items()}


async def seed(db: AsyncSession) -> None:
    """Залить справочники, правила и демо-учётки.

    Идемпотентно: на непустой базе не делает ничего, поэтому перезапуск
    контейнера не плодит дубли и не затирает изменённые правила.
    """
    if (await db.execute(select(Role.id))).first() is not None:
        return

    roles = {name: Role(name=name, description=text) for name, text in ROLES}
    elements = {name: BusinessElement(name=name, description=text) for name, text in ELEMENTS}
    db.add_all([*roles.values(), *elements.values()])
    await db.flush()

    for role_name, grants in MATRIX.items():
        for element_name, letters in grants.items():
            db.add(
                AccessRule(
                    role_id=roles[role_name].id,
                    element_id=elements[element_name].id,
                    **flags(letters),
                )
            )

    for last, first, middle, email, password, role_name in DEMO_USERS:
        db.add(
            User(
                last_name=last,
                first_name=first,
                middle_name=middle,
                email=email,
                password_hash=hash_password(password),
                role_id=roles[role_name].id,
            )
        )

    await db.flush()
