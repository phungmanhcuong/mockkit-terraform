"""The fixture aws_mock: an empty AWS account for one test."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from .mock import AwsMock


@pytest.fixture
def aws_mock() -> Iterator[AwsMock]:
    with AwsMock() as aws:
        yield aws
