import pytest

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.testing.builders import make_ctx


@pytest.fixture
def ctx() -> SecurityContext:
    return make_ctx()
