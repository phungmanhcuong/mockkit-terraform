"""An AWS on your computer for `terraform test`, checked against recorded answers of real AWS."""

from .mock import AwsMock

__all__ = ["AwsMock"]
__version__ = "0.1.0"
