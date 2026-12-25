"""Stands in for the "halo" package, which FLOSS uses only to draw a progress animation."""


class Halo:
    def __init__(self, *_: object, **__: object) -> None:
        pass

    def __enter__(self) -> "Halo":
        return self

    def __exit__(self, *_: object) -> None:
        pass
