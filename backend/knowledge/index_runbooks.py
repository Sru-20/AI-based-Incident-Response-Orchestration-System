"""CLI: index the canonical runbooks into the control database's pgvector table."""

from __future__ import annotations

from database import SessionLocal, init_db
from knowledge.vector_retriever import index_runbooks


def main() -> None:
    init_db()
    with SessionLocal() as db:
        indexed = index_runbooks(db)
    print(f"Indexed {indexed} runbook chunks.")


if __name__ == "__main__":
    main()
