"""Minimal stand-in for the stdlib cgitb module (removed in Python 3.13); Chutney only calls enable()."""


def enable(*_args, **_kwargs) -> None:
    return None
