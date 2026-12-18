"""WinRT GATT peripheral transport (Windows 11 only, unverified on device).

Publishes the Muse Link setup service via GattServiceProvider:
RX characteristic (write / write-without-response), TX (read / notify).
Also best-effort publishes manufacturer data 0xFFFF/[0x00] (the paired
flag the apps read) via BluetoothLEAdvertisementPublisher, since
GattServiceProvider cannot set manufacturer data or a custom local name:
Windows advertises the computer name, not MuseGadgetXXXXXX. Whether the
Muse app finds the device by service UUID alone is the main unknown of
this tool; see README troubleshooting.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import Callable

from .framing import CHUNK_STAGGER_S, MAX_PACKET_BYTES

log = logging.getLogger(__name__)

SERVICE_UUID = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c"
RX_UUID = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01"
TX_UUID = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c"
PAIRED_FLAG_COMPANY_ID = 0xFFFF
_ASSUMED_MTU = MAX_PACKET_BYTES + 3


class BluetoothUnavailable(RuntimeError):
    pass


def _buffer(data: bytes):
    from winrt.windows.storage.streams import DataWriter
    writer = DataWriter()
    writer.write_bytes(data)
    return writer.detach_buffer()


def _bytes_from_buffer(buffer) -> bytes:
    from winrt.windows.storage.streams import DataReader
    reader = DataReader.from_buffer(buffer)
    data = bytearray(reader.unconsumed_buffer_length)
    reader.read_bytes(data)
    return bytes(data)


class WinRtTransport:
    """Implements the SetupController Transport protocol on asyncio."""

    def __init__(self, on_write: Callable[[bytes], None],
                 on_disconnect: Callable[[], None]) -> None:
        self._on_write = on_write
        self._on_disconnect = on_disconnect
        self._mtu = _ASSUMED_MTU
        self._loop: asyncio.AbstractEventLoop | None = None
        self._provider = None
        self._publisher = None
        self._tx = None
        self._last_tx_value = b""
        self._had_subscriber = False
        self._send_lock = asyncio.Lock()
        self._tasks: set[asyncio.Task] = set()

    # -- Transport protocol (called from the controller worker thread) ----

    def mtu(self) -> int:
        return self._mtu

    def send_packets(self, packets: list[bytes]) -> None:
        if self._loop is None:
            return
        future = asyncio.run_coroutine_threadsafe(
            self._send_packets(packets), self._loop)
        future.result(timeout=30)

    def disconnect(self, delay: float) -> None:
        # WinRT has no server-side disconnect for a subscribed client;
        # stopping advertising is the closest equivalent. The pairing
        # session is already cleared by the controller on error.
        log.info("disconnect requested (delay %.1fs); stopping advertising", delay)
        if self._loop is not None:
            self._loop.call_later(delay, self._stop_advertising)

    # -- Lifecycle (asyncio thread) ----------------------------------------

    async def start(self) -> None:
        from uuid import UUID

        from winrt.windows.devices.bluetooth import BluetoothAdapter
        from winrt.windows.devices.bluetooth.genericattributeprofile import (
            GattCharacteristicProperties,
            GattLocalCharacteristicParameters,
            GattProtectionLevel,
            GattServiceProvider,
            GattServiceProviderAdvertisingParameters,
        )

        self._loop = asyncio.get_running_loop()
        adapter = await BluetoothAdapter.get_default_async()
        if adapter is None:
            raise BluetoothUnavailable(
                "找不到藍牙介面卡。請確認藍牙已開啟、驅動正常。")
        if not adapter.is_low_energy_supported:
            raise BluetoothUnavailable("這張藍牙介面卡不支援 Bluetooth Low Energy。")
        if not adapter.is_peripheral_role_supported:
            raise BluetoothUnavailable(
                "這張藍牙介面卡不支援 peripheral 角色，無法被手機配對。"
                "請換一張支援 BLE peripheral 的藍牙（多數 Intel 藍牙可以），"
                "或等 Pi 開機用官方 Linux client 配對。")
        log.info("adapter ok: LE + peripheral supported")

        result = await GattServiceProvider.create_async(UUID(SERVICE_UUID))
        if result.service_provider is None:
            raise BluetoothUnavailable(
                f"建立 GATT service 失敗: {result.error}。"
                "可能藍牙被關閉、被其他程式占用，或系統原則禁止。")
        self._provider = result.service_provider
        service = self._provider.service

        async def make_char(uuid: str, properties) -> object:
            params = GattLocalCharacteristicParameters()
            params.characteristic_properties = properties
            params.read_protection_level = GattProtectionLevel.PLAIN
            params.write_protection_level = GattProtectionLevel.PLAIN
            char_result = await service.create_characteristic_async(
                UUID(uuid), params)
            if char_result.characteristic is None:
                raise BluetoothUnavailable(
                    f"建立 characteristic {uuid} 失敗: {char_result.error}")
            return char_result.characteristic

        props = GattCharacteristicProperties
        rx = await make_char(RX_UUID, props.WRITE | props.WRITE_WITHOUT_RESPONSE)
        self._tx = await make_char(TX_UUID, props.READ | props.NOTIFY)
        rx.add_write_requested(self._on_write_requested)
        self._tx.add_read_requested(self._on_read_requested)
        self._tx.add_subscribed_clients_changed(self._on_subscribed_changed)
        self._provider.add_advertisement_status_changed(
            lambda sender, args: log.info(
                "advertisement status: %s (error %s)", args.status, args.error))

        adv = GattServiceProviderAdvertisingParameters()
        adv.is_connectable = True
        adv.is_discoverable = True
        self._provider.start_advertising(adv)
        log.info("advertising setup service %s", SERVICE_UUID)
        self._start_manufacturer_publisher()

    def _start_manufacturer_publisher(self) -> None:
        try:
            from winrt.windows.devices.bluetooth.advertisement import (
                BluetoothLEAdvertisementPublisher,
                BluetoothLEManufacturerData,
            )
            self._publisher = BluetoothLEAdvertisementPublisher()
            self._publisher.advertisement.manufacturer_data.append(
                BluetoothLEManufacturerData(
                    PAIRED_FLAG_COMPANY_ID, _buffer(bytes([0]))))
            self._publisher.start()
            log.info("manufacturer-data advertisement started (status %s)",
                     self._publisher.status)
        except Exception as exc:  # best effort only
            log.warning("manufacturer-data advertisement failed (ignored): %s", exc)
            self._publisher = None

    def _stop_advertising(self) -> None:
        try:
            if self._provider is not None:
                self._provider.stop_advertising()
        except Exception as exc:
            log.warning("stop advertising failed: %s", exc)
        try:
            if self._publisher is not None:
                self._publisher.stop()
        except Exception:
            pass

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._stop_advertising)

    # -- WinRT event handlers (WinRT threads) -------------------------------

    def _spawn(self, coro) -> None:
        if self._loop is None:
            coro.close()
            return
        task = asyncio.run_coroutine_threadsafe(coro, self._loop)
        self._tasks.add(task)
        task.add_done_callback(lambda t: self._tasks.discard(t))

    def _on_write_requested(self, sender, args) -> None:
        deferral = args.get_deferral()

        async def handle() -> None:
            try:
                request = await args.get_request_async()
                data = _bytes_from_buffer(request.value)
                from winrt.windows.devices.bluetooth.genericattributeprofile import (
                    GattWriteOption,
                )
                if request.option == GattWriteOption.WRITE_WITH_RESPONSE:
                    request.respond()
                log.debug("RX write %d bytes", len(data))
                self._on_write(data)
            except Exception:
                log.exception("write request failed")
            finally:
                deferral.complete()

        self._spawn(handle())

    def _on_read_requested(self, sender, args) -> None:
        deferral = args.get_deferral()

        async def handle() -> None:
            try:
                request = await args.get_request_async()
                request.respond_with_value(_buffer(self._last_tx_value))
            except Exception:
                log.exception("read request failed")
            finally:
                deferral.complete()

        self._spawn(handle())

    def _on_subscribed_changed(self, sender, args) -> None:
        try:
            clients = list(sender.subscribed_clients)
        except Exception:
            clients = []
        log.info("subscribed clients: %d", len(clients))
        for client in clients:
            try:
                pdu = int(client.max_pdu_size)
                if pdu > 0:
                    self._mtu = pdu
                    log.info("client max PDU %d -> MTU %d", pdu, self._mtu)
            except Exception:
                pass
        if clients:
            self._had_subscriber = True
        elif self._had_subscriber:
            self._had_subscriber = False
            self._mtu = _ASSUMED_MTU
            threading.Thread(target=self._on_disconnect, daemon=True).start()

    async def _send_packets(self, packets: list[bytes]) -> None:
        async with self._send_lock:
            for i, packet in enumerate(packets):
                if i:
                    await asyncio.sleep(CHUNK_STAGGER_S)
                self._last_tx_value = packet
                clients = []
                try:
                    clients = list(self._tx.subscribed_clients)
                except Exception:
                    pass
                if clients:
                    for client in clients:
                        result = await self._tx.notify_value_async(
                            _buffer(packet), client)
                        log.debug("notify -> %s", result.status)
                else:
                    log.warning("notify with no subscribed client (%d bytes)",
                                len(packet))
                    await self._tx.notify_value_async(_buffer(packet))
