"""Мини-Steam. Установка: pip install fastapi uvicorn
Запуск: uvicorn main:app --reload    Проверка: http://127.0.0.1:8000/docs
"""
import hashlib
import hmac
import secrets
import sqlite3
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

DB = "steam.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
    login TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users);
CREATE TABLE IF NOT EXISTS games(id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT,
    price INTEGER NOT NULL, release_date TEXT);
CREATE TABLE IF NOT EXISTS genres(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS game_genres(game_id INTEGER REFERENCES games, genre_id INTEGER REFERENCES genres,
    PRIMARY KEY(game_id, genre_id));
CREATE TABLE IF NOT EXISTS wishlist(user_id INTEGER REFERENCES users, game_id INTEGER REFERENCES games,
    added_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id, game_id));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users,
    total INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER REFERENCES orders, game_id INTEGER REFERENCES games,
    price INTEGER NOT NULL, PRIMARY KEY(order_id, game_id));
CREATE TABLE IF NOT EXISTS library(user_id INTEGER REFERENCES users, game_id INTEGER REFERENCES games,
    order_id INTEGER REFERENCES orders, PRIMARY KEY(user_id, game_id));

INSERT OR IGNORE INTO genres VALUES (1,'Экшен'), (2,'Головоломка'), (3,'RPG');
INSERT OR IGNORE INTO games VALUES
    (1,'Portal 2','Головоломка с порталами',385,'2011-04-18'),
    (2,'Half-Life 2','Шутер',385,'2004-11-16'),
    (3,'The Witcher 3','Ролевая игра',1199,'2015-05-18');
INSERT OR IGNORE INTO game_genres VALUES (1,2), (1,1), (2,1), (3,3);
"""


def connect():
    con = sqlite3.connect(DB, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def get_db():
    con = connect()
    try:
        yield con
    finally:
        con.close()


with connect() as con:
    con.executescript(SCHEMA)

app = FastAPI(title="Мини-Steam")
bearer = HTTPBearer()


def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer), db=Depends(get_db)) -> int:
    row = db.execute("SELECT user_id FROM sessions WHERE token=?", (cred.credentials,)).fetchone()
    if not row:
        raise HTTPException(401, "Неверный токен")
    return row["user_id"]


def hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return f"{salt.hex()}:{digest.hex()}"


class Register(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    login: str = Field(min_length=3)
    password: str = Field(min_length=8)


class Auth(BaseModel):
    login: str
    password: str


class GameId(BaseModel):
    gameId: int


class Buy(BaseModel):
    gameIds: list[int] = Field(min_length=1)


@app.get("/api/game/getlist")
def get_games(genreId: int | None = None, minPrice: int | None = None, maxPrice: int | None = None,
              search: str | None = None, sort: Literal["title", "price", "release_date"] = "title",
              page: int = Query(1, ge=1), limit: int = Query(20, ge=1, le=100), db=Depends(get_db)):
    where, params = [], []
    if genreId is not None:
        where.append("id IN (SELECT game_id FROM game_genres WHERE genre_id=?)")
        params.append(genreId)
    if minPrice is not None:
        where.append("price >= ?")
        params.append(minPrice)
    if maxPrice is not None:
        where.append("price <= ?")
        params.append(maxPrice)
    if search:
        where.append("title LIKE ?")
        params.append(f"%{search}%")
    condition = " WHERE " + " AND ".join(where) if where else ""

    total = db.execute("SELECT COUNT(*) FROM games" + condition, params).fetchone()[0]
    rows = db.execute(f"SELECT id, title, price FROM games{condition} ORDER BY {sort} LIMIT ? OFFSET ?",
                      params + [limit, (page - 1) * limit]).fetchall()
    items = []
    for r in rows:
        genres = db.execute("SELECT name FROM genres JOIN game_genres ON genre_id=id WHERE game_id=?",
                            (r["id"],)).fetchall()
        items.append({"gameId": r["id"], "title": r["title"], "price": r["price"],
                      "genres": [g["name"] for g in genres]})
    return {"total": total, "items": items}


@app.post("/api/users/register", status_code=201)
def register(data: Register, db=Depends(get_db)):
    try:
        with db:
            cur = db.execute("INSERT INTO users(email, login, password_hash) VALUES (?,?,?)",
                             (data.email, data.login, hash_password(data.password, secrets.token_bytes(16))))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Email или логин занят")
    return {"userId": cur.lastrowid}


@app.post("/api/users/auth")
def auth(data: Auth, db=Depends(get_db)):
    user = db.execute("SELECT id, password_hash FROM users WHERE login=?", (data.login,)).fetchone()
    if user:
        salt = bytes.fromhex(user["password_hash"].split(":")[0])
        if hmac.compare_digest(hash_password(data.password, salt), user["password_hash"]):
            token = secrets.token_urlsafe(32)
            with db:
                db.execute("INSERT INTO sessions VALUES (?,?)", (token, user["id"]))
            return {"token": token}
    raise HTTPException(401, "Неверный логин или пароль")


@app.get("/api/wishlist/getlist")
def wishlist(user_id: int = Depends(current_user), db=Depends(get_db)):
    rows = db.execute("SELECT id AS gameId, title, price FROM games JOIN wishlist ON game_id=id "
                      "WHERE user_id=?", (user_id,)).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/wishlist/add", status_code=201)
def wishlist_add(data: GameId, user_id: int = Depends(current_user), db=Depends(get_db)):
    if not db.execute("SELECT 1 FROM games WHERE id=?", (data.gameId,)).fetchone():
        raise HTTPException(404, "Игра не найдена")
    if db.execute("SELECT 1 FROM library WHERE user_id=? AND game_id=?", (user_id, data.gameId)).fetchone():
        raise HTTPException(409, "Игра уже куплена")
    with db:
        db.execute("INSERT OR IGNORE INTO wishlist(user_id, game_id) VALUES (?,?)", (user_id, data.gameId))
    return {"success": True}


@app.post("/api/wishlist/remove")
def wishlist_remove(data: GameId, user_id: int = Depends(current_user), db=Depends(get_db)):
    with db:
        db.execute("DELETE FROM wishlist WHERE user_id=? AND game_id=?", (user_id, data.gameId))
    return {"success": True}


@app.post("/api/game/buy", status_code=201)
def buy(data: Buy, user_id: int = Depends(current_user), db=Depends(get_db)):
    """Учебная покупка: настоящей оплаты нет."""
    ids = list(dict.fromkeys(data.gameIds))
    marks = ",".join("?" * len(ids))
    games = db.execute(f"SELECT id, price FROM games WHERE id IN ({marks})", ids).fetchall()
    if len(games) != len(ids):
        raise HTTPException(404, "Игра не найдена")
    total = sum(g["price"] for g in games)
    try:
        with db:  # одна транзакция: либо всё, либо ничего
            order_id = db.execute("INSERT INTO orders(user_id, total) VALUES (?,?)",
                                  (user_id, total)).lastrowid
            for g in games:
                db.execute("INSERT INTO order_items VALUES (?,?,?)", (order_id, g["id"], g["price"]))
                db.execute("INSERT INTO library VALUES (?,?,?)", (user_id, g["id"], order_id))
                db.execute("DELETE FROM wishlist WHERE user_id=? AND game_id=?", (user_id, g["id"]))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Игра уже куплена")
    return {"orderId": order_id, "total": total}