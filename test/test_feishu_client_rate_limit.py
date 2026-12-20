"""``LarkClient``: a message Feishu refuses for frequency is sent again.

Apart from ``test_feishu_client.py``, which sits at the file-line cap. A text
chunk (``_send_chunks``) and the image message of ``send_image_reply`` (the
renderer's leg) and ``send_new_image`` (the mirrored picture) go through the
same retry; the picture's bytes are uploaded once. The SDK is faked only where
the call reaches it: the request builders and the ``image`` and ``message``
resources, which answer from a scripted list of codes.
"""

from __future__ import annotations

import json
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Iterator

import pytest

from kiro_crew.feishu import client as client_mod
from kiro_crew.feishu.client import LarkClient


class _Fields:
    """A request builder whose setters each record a field; ``build()`` returns them."""

    def __init__(self) -> None:
        self.fields: dict[str, Any] = {}

    def __getattr__(self, name: str) -> Any:
        def _set(value: Any) -> "_Fields":
            self.fields[name] = value
            return self

        return _set

    def build(self) -> dict[str, Any]:
        return dict(self.fields)


def _resp(code: int, **extra: Any) -> Any:
    return types.SimpleNamespace(success=lambda: code == 0, code=code, msg="", **extra)


class _Image:
    """Every upload succeeds unless ``codes`` scripts a refusal."""

    def __init__(self) -> None:
        self.codes: list[int] = []
        self.uploads = 0

    def create(self, req: dict[str, Any]) -> Any:
        self.uploads += 1
        code = self.codes.pop(0) if self.codes else 0
        key = f"img_key_{self.uploads}" if code == 0 else None
        return _resp(code, data=types.SimpleNamespace(image_key=key))


class _Message:
    """Answers each reply or create with the next scripted code; 0 stores the message."""

    def __init__(self) -> None:
        self.codes: list[int] = []
        self.replied: list[str] = []
        self.stored: list[str] = []

    def _answer(self, content: str) -> Any:
        code = self.codes.pop(0) if self.codes else 0
        self.replied.append(content)
        if code == 0:
            self.stored.append(content)
        return _resp(code, data=types.SimpleNamespace(message_id=f"om_{len(self.replied)}"))

    def reply(self, req: dict[str, Any]) -> Any:
        return self._answer(req["request_body"]["content"])

    def create(self, req: dict[str, Any]) -> Any:
        return self._answer(req["request_body"]["content"])


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[LarkClient]:
    im_v1 = types.ModuleType("lark_oapi.api.im.v1")
    for name in (
        "CreateImageRequest",
        "CreateImageRequestBody",
        "ReplyMessageRequest",
        "ReplyMessageRequestBody",
        "CreateMessageRequest",
        "CreateMessageRequestBody",
    ):
        setattr(im_v1, name, types.SimpleNamespace(builder=_Fields))
    monkeypatch.setitem(sys.modules, "lark_oapi.api.im.v1", im_v1)
    monkeypatch.setattr(client_mod, "_RATE_LIMIT_RETRY_SECS", 0.0)
    # Built without __init__, which needs the real SDK to construct its clients.
    lark_client = object.__new__(LarkClient)
    sdk = types.SimpleNamespace(
        im=types.SimpleNamespace(v1=types.SimpleNamespace(image=_Image(), message=_Message()))
    )
    lark_client._lark = sdk
    lark_client._lark_files = sdk
    lark_client._executor = ThreadPoolExecutor(max_workers=1)
    lark_client._download_executor = ThreadPoolExecutor(max_workers=1)
    yield lark_client
    lark_client._executor.shutdown(wait=True)
    lark_client._download_executor.shutdown(wait=True)


def _sdk(client: LarkClient) -> tuple[_Image, _Message]:
    v1 = client._lark.im.v1
    return v1.image, v1.message


_IMAGE_CONTENT = json.dumps({"image_key": "img_key_1"})


@pytest.mark.asyncio
async def test_a_chunk_refused_for_frequency_is_sent_again(client: LarkClient) -> None:
    _, message = _sdk(client)
    message.codes = [230020, 99991400]
    assert await client.send_reply("om_1", "hello") is True
    assert message.replied == ['{"text": "hello"}'] * 3


@pytest.mark.asyncio
async def test_a_chunk_refused_three_times_stops_the_send(client: LarkClient) -> None:
    _, message = _sdk(client)
    message.codes = [230020] * 3
    assert await client.send_reply("om_1", "hello") is False
    assert len(message.replied) == 3


@pytest.mark.asyncio
async def test_any_other_refusal_stops_after_one_attempt(client: LarkClient) -> None:
    _, message = _sdk(client)
    message.codes = [99991672]
    assert await client.send_reply("om_1", "hello") is False
    assert len(message.replied) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [230020, 99991400])
async def test_an_image_reply_refused_for_frequency_is_sent_again(
    client: LarkClient, code: int
) -> None:
    image, message = _sdk(client)
    message.codes = [code]
    assert await client.send_image_reply("om_anchor", b"\x89PNG") is True
    assert message.stored == [_IMAGE_CONTENT]
    # The retry sends the image message again; the bytes are uploaded once.
    assert image.uploads == 1
    assert message.replied == [_IMAGE_CONTENT] * 2


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [230020, 99991400])
async def test_a_new_image_refused_for_frequency_is_sent_again(
    client: LarkClient, code: int
) -> None:
    image, message = _sdk(client)
    message.codes = [code, code]
    assert await client.send_new_image("open_id", "ou_1", b"\x89PNG") is True
    assert message.stored == [_IMAGE_CONTENT]
    assert image.uploads == 1
    assert message.replied == [_IMAGE_CONTENT] * 3


@pytest.mark.asyncio
async def test_an_image_refused_three_times_is_reported_lost(client: LarkClient) -> None:
    image, message = _sdk(client)
    message.codes = [230020] * 3
    assert await client.send_image_reply("om_anchor", b"\x89PNG") is False
    assert message.stored == []
    assert len(message.replied) == 3
    assert image.uploads == 1


@pytest.mark.asyncio
async def test_any_other_image_refusal_stops_after_one_attempt(client: LarkClient) -> None:
    _, message = _sdk(client)
    message.codes = [99991672]
    assert await client.send_image_reply("om_anchor", b"\x89PNG") is False
    assert len(message.replied) == 1
    message.codes = [99991672]
    assert await client.send_new_image("open_id", "ou_1", b"\x89PNG") is False
    assert len(message.replied) == 2


@pytest.mark.asyncio
async def test_a_refused_upload_is_not_retried(client: LarkClient) -> None:
    image, message = _sdk(client)
    image.codes = [99991400]
    assert await client.send_image_reply("om_anchor", b"\x89PNG") is False
    assert image.uploads == 1
    assert message.replied == []


@pytest.mark.asyncio
async def test_file_send_upload_and_send_still_raise_on_the_first_refusal(
    client: LarkClient,
) -> None:
    # file_send's legs (upload_new_file + send_uploaded_file) are not retried:
    # the transport re-decides the DM between them and reports the refusal.
    image, message = _sdk(client)
    msg_type, content = await client.upload_new_file(b"\x89PNG", as_image=True)
    message.codes = [230020]
    with pytest.raises(client_mod.FeishuRateLimited):
        await client.send_uploaded_file("open_id", "ou_1", msg_type, content)
    assert len(message.replied) == 1
    assert image.uploads == 1
