import pytest

from panasa_runtime_core.contracts import SecurityContext
from tests.factories import make_ctx


@pytest.fixture
def ctx() -> SecurityContext:
    return make_ctx()
