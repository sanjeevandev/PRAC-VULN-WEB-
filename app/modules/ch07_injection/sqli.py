"""Adapter for Chapter 07 (02-sql-injection.md).

Re-exports the existing dual-mode (Mode A vulnerable / Mode B secure) SQL functions
without altering current storefront routes, templates, or database behavior.
"""

from app.queries import (
    ALLOWED_CATEGORIES,
    filter_products_by_category,
    lookup_order_by_ref,
    search_products,
)
from app.services.auth_service import authenticate_user

__all__ = [
    "ALLOWED_CATEGORIES",
    "authenticate_user",
    "filter_products_by_category",
    "lookup_order_by_ref",
    "search_products",
]
