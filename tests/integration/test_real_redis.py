from __future__ import annotations

import os
import uuid

import pytest

from codex_sync.remote import ConcurrentUpdateError, RedisVault


@pytest.mark.integration
def test_real_redis_lua_time_auth_and_transport() -> None:
    """Exercise Redis features fakeredis cannot faithfully emulate.

    Supply a redis:// or rediss:// URL, including credentials when the test server
    requires authentication. A random vault keeps the test isolated.
    """
    url = os.environ.get("CODEX_SYNC_TEST_REDIS_URL")
    if not url:
        pytest.skip("set CODEX_SYNC_TEST_REDIS_URL to run the real Redis suite")
    remote = RedisVault.from_url(url, f"integration-{uuid.uuid4()}")
    try:
        assert remote.ping()
        assert remote.server_time() > 0
        remote.publish("opaque", None, "one", b"ciphertext-one")
        remote.publish("opaque", "one", "two", b"ciphertext-two")
        assert remote.head("opaque") == "two"
        with pytest.raises(ConcurrentUpdateError):
            remote.publish("opaque", "one", "lost", b"ciphertext")
    finally:
        remote.remove("opaque")
        remote.client.delete(remote.metadata_key)
