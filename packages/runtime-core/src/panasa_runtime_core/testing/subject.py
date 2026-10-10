"""In-memory ``SubjectKeyRing`` for tests (R4-5). Test-only; keys are fixed, non-secret bytes."""

from panasa_runtime_core.contracts.subject import HmacSubjectBinder, ProtectedKeyMaterial


def _test_key(version: int) -> bytes:
    return bytes((version * 7 + i) % 256 for i in range(32))


class TestSubjectKeyRing(ProtectedKeyMaterial):
    """Versioned key ring with explicit rotation and retirement."""

    __test__ = False  # not a pytest class

    __slots__ = ("_current", "_keys")

    def __init__(self) -> None:
        self._keys: dict[int, bytes] = {1: _test_key(1)}
        self._current = 1

    def current_version(self) -> int:
        return self._current

    def key(self, version: int) -> bytes | None:
        return self._keys.get(version)

    def rotate(self) -> int:
        """Add a new current version; older versions stay available for resume."""
        self._current = max(self._keys) + 1
        self._keys[self._current] = _test_key(self._current)
        return self._current

    def retire(self, version: int) -> None:
        self._keys.pop(version, None)

    def put(self, version: int, key: bytes) -> None:
        self._keys[version] = key


def make_binder() -> tuple[HmacSubjectBinder, TestSubjectKeyRing]:
    keys = TestSubjectKeyRing()
    return HmacSubjectBinder(keys), keys
