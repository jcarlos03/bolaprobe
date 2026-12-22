"""A shop API that can run with or without a BOLA flaw.

Both modes run the same code. The only difference is the ownership check in
``find_order``: the vulnerable mode returns any order to any logged-in user.
"""

from itertools import count
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

# Fake credentials for a local demo. They give access to nothing else.
TOKENS = {"demo-token-alice": 1, "demo-token-bob": 2}


class OrderIn(BaseModel):
    item: str
    note: str


class OrderPatch(BaseModel):
    item: str | None = None
    note: str | None = None


class NoteIn(BaseModel):
    text: str


def create_app(vulnerable: bool) -> FastAPI:
    app = FastAPI(title="Demo shop API", version="1.0.0")
    bearer = HTTPBearer(auto_error=False)
    order_ids, note_ids = count(1), count(1)
    orders: dict[int, dict] = {}
    notes: dict[int, dict] = {}
    profiles = {
        1: {"id": 1, "name": "Alice", "email": "alice@example.test"},
        2: {"id": 2, "name": "Bob", "email": "bob@example.test"},
    }
    products = {1: {"id": 1, "name": "Mechanical keyboard", "price": 79}}

    def current_user(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> int:
        user_id = TOKENS.get(credentials.credentials) if credentials else None
        if user_id is None:
            raise HTTPException(401, "Invalid or missing token")
        return user_id

    CurrentUser = Annotated[int, Depends(current_user)]

    def find_order(order_id: int, user_id: int) -> dict:
        order = orders.get(order_id)
        if order is None:
            raise HTTPException(404, "Order not found")
        # THE FIX. Being logged in is not enough: the order must belong to the caller.
        # It answers 404 instead of 403 so that callers cannot learn which IDs exist.
        if not vulnerable and order["owner_id"] != user_id:
            raise HTTPException(404, "Order not found")
        return order

    @app.post("/orders", status_code=201)
    def create_order(data: OrderIn, user_id: CurrentUser) -> dict:
        order = {"id": next(order_ids), "owner_id": user_id, **data.model_dump()}
        orders[order["id"]] = order
        return order

    @app.get("/orders/{order_id}")
    def read_order(order_id: int, user_id: CurrentUser) -> dict:
        return find_order(order_id, user_id)

    @app.put("/orders/{order_id}")
    def replace_order(order_id: int, data: OrderIn, user_id: CurrentUser) -> dict:
        order = find_order(order_id, user_id)
        order.update(data.model_dump())
        return order

    @app.patch("/orders/{order_id}")
    def edit_order(order_id: int, data: OrderPatch, user_id: CurrentUser) -> dict:
        order = find_order(order_id, user_id)
        order.update(data.model_dump(exclude_none=True))
        return order

    @app.delete("/orders/{order_id}", status_code=204)
    def delete_order(order_id: int, user_id: CurrentUser) -> None:
        find_order(order_id, user_id)
        del orders[order_id]

    # Notes are safe in both modes, but they answer 200 even when access is denied.
    # A scanner that only looks at status codes reports them by mistake.
    def owns_note(note_id: int, user_id: int) -> bool:
        return note_id in notes and notes[note_id]["owner_id"] == user_id

    @app.post("/notes", status_code=201)
    def create_note(data: NoteIn, user_id: CurrentUser) -> dict:
        note = {"id": next(note_ids), "owner_id": user_id, "text": data.text}
        notes[note["id"]] = note
        return note

    @app.get("/notes/{note_id}")
    def read_note(note_id: int, user_id: CurrentUser) -> dict:
        if note_id not in notes:
            raise HTTPException(404, "Note not found")
        return notes[note_id] if owns_note(note_id, user_id) else {"error": "access denied"}

    @app.put("/notes/{note_id}")
    def replace_note(note_id: int, data: NoteIn, user_id: CurrentUser) -> dict:
        if not owns_note(note_id, user_id):
            return {"error": "access denied"}
        notes[note_id]["text"] = data.text
        return notes[note_id]

    @app.delete("/notes/{note_id}")
    def delete_note(note_id: int, user_id: CurrentUser) -> dict:
        if not owns_note(note_id, user_id):
            return {"error": "access denied"}
        del notes[note_id]
        return {"deleted": True}

    @app.get("/profile/{user_id}")
    def read_profile(user_id: int, caller: CurrentUser) -> dict:
        if user_id != caller:
            raise HTTPException(403, "This profile belongs to another user")
        return profiles[user_id]

    @app.get("/products/{product_id}")
    def read_product(product_id: int) -> dict:
        if product_id not in products:
            raise HTTPException(404, "Product not found")
        return products[product_id]

    # Safe in both modes. bolaprobe v1 does not test actions, so it reports this as SKIPPED.
    @app.post("/notes/{note_id}/archive")
    def archive_note(note_id: int, user_id: CurrentUser) -> dict:
        if not owns_note(note_id, user_id):
            raise HTTPException(404, "Note not found")
        return {"archived": True}

    return app
