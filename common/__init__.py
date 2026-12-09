"""Shared primitives for shared control-plane services.

Nothing in this package holds authority. Authority lives in the auth service and
is exercised through the clients here; this package only provides the plumbing
that makes those calls safe and consistent.
"""
