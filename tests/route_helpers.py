"""List an app's routes on every supported FastAPI version."""


def all_routes(app):
    """Newer FastAPI keeps included routers nested in ``app.routes``; older versions copy their routes into it."""
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:
        return list(app.routes)
    return list(iter_route_contexts(app.routes))


def is_route_type(route, kind) -> bool:
    return isinstance(getattr(route, "original_route", route), kind)
