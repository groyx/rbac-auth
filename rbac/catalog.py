"""Демонстрационный каталог.

Товары, магазины и заказы интересны не сами по себе, а как объекты, на которых
видно работу движка прав. Таблиц под них нет намеренно: хранение здесь ничего
не добавляет, а в памяти состояние создаётся заново на каждое приложение, и
тесты не портят его друг другу.

Поле `owner_id` настоящее и это не украшение: без него разница между
`read_permission` и `read_all_permission` не проверяется никак, а она и есть
смысловая середина всей системы.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from rbac.permissions import Access, require
from rbac.schemas import ObjectIn, ObjectOut

# owner_id ссылается на демо-учётки из seed.py: 1 admin, 2 manager, 3 user, 4 guest
PRODUCTS = [
    {"id": 1, "name": "Перфоратор Bosch", "owner_id": 2},
    {"id": 2, "name": "Шуруповёрт Makita", "owner_id": 3},
    {"id": 3, "name": "Набор бит, 32 предмета", "owner_id": 3},
]

STORES = [
    {"id": 1, "name": "Склад на Ленина", "owner_id": 2},
    {"id": 2, "name": "Пункт выдачи Центр", "owner_id": 1},
]

ORDERS = [
    {"id": 1, "name": "Заказ 1024", "owner_id": 3},
    {"id": 2, "name": "Заказ 1025", "owner_id": 4},
    {"id": 3, "name": "Заказ 1026", "owner_id": 2},
]

DATASETS = {"products": PRODUCTS, "stores": STORES, "orders": ORDERS}


def _fetch(store: dict[int, dict], obj_id: int) -> dict:
    obj = store.get(obj_id)
    if obj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Не найдено")
    return obj


def _ensure_owned(access: Access, obj: dict) -> None:
    """Право «на свои объекты» упирается в чужой объект.

    Отвечаем 403, а не 404. Прятать чужие объекты за «не найдено» умеет закрыть
    перебор идентификаторов, но здесь честный код важнее: клиент должен видеть
    разницу между «такого нет» и «есть, но не твоё».
    """
    if not access.owns(obj["owner_id"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Объект принадлежит другому пользователю",
        )


def build_router(element: str, rows: list[dict]) -> APIRouter:
    store = {row["id"]: dict(row) for row in rows}
    next_id = max(store, default=0) + 1
    router = APIRouter(prefix=f"/{element}", tags=[element])

    @router.get("", response_model=list[ObjectOut])
    async def list_objects(access: Access = Depends(require(element, "read"))):
        return [obj for obj in store.values() if access.owns(obj["owner_id"])]

    @router.get("/{obj_id}", response_model=ObjectOut)
    async def read_object(
        obj_id: int, access: Access = Depends(require(element, "read"))
    ):
        obj = _fetch(store, obj_id)
        _ensure_owned(access, obj)
        return obj

    @router.post("", response_model=ObjectOut, status_code=status.HTTP_201_CREATED)
    async def create_object(
        body: ObjectIn, access: Access = Depends(require(element, "create"))
    ):
        nonlocal next_id
        obj = {"id": next_id, "name": body.name, "owner_id": access.user.id}
        store[next_id] = obj
        next_id += 1
        return obj

    @router.patch("/{obj_id}", response_model=ObjectOut)
    async def update_object(
        obj_id: int,
        body: ObjectIn,
        access: Access = Depends(require(element, "update")),
    ):
        obj = _fetch(store, obj_id)
        _ensure_owned(access, obj)
        obj["name"] = body.name
        return obj

    @router.delete("/{obj_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_object(
        obj_id: int, access: Access = Depends(require(element, "delete"))
    ):
        obj = _fetch(store, obj_id)
        _ensure_owned(access, obj)
        del store[obj_id]

    return router
