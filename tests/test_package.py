"""Tests for the public package API."""

import inspect

import age_rt


def test_all_names_exist():
    """Every name in __all__ is defined in the module."""
    for name in age_rt.__all__:
        assert hasattr(age_rt, name), f"{name} is in __all__ but not defined"


def test_all_covers_public_definitions():
    """Every public class and function defined in the module is exported."""
    public_definitions = {
        name
        for name, obj in inspect.getmembers(age_rt)
        if not name.startswith("_")
        and (inspect.isclass(obj) or inspect.isfunction(obj))
        and getattr(obj, "__module__", None) == age_rt.__name__
    }
    assert public_definitions <= set(age_rt.__all__)
