import binascii
import datetime as dt
import logging
import mmap
import struct
from dataclasses import asdict, dataclass, field
from io import BytesIO
from typing import Optional, Union

from construct import (
    ConstError,
    CString,
    EnumIntegerString,
    GreedyRange,
    Int32ul,
    Int64ul,
    StreamError,
)

from regipy.exceptions import (
    NoRegistrySubkeysException,
    RegipyGeneralException,
    RegistryKeyNotFoundException,
    RegistryParsingException,
    RegistryValueNotFoundException,
    UnidentifiedHiveException,
)
from regipy.hive_types import SUPPORTED_HIVE_TYPES
from regipy.security_utils import convert_sid, get_acls
from regipy.structs import (
    BIG_DATA_BLOCK,
    CM_KEY_NODE,
    DEFAULT_VALUE,
    FAST_LEAF_SIGNATURE,
    HASH_LEAF_SIGNATURE,
    HBIN_HEADER,
    INDEX_LEAF,
    INDEX_ROOT,
    INDEX_ROOT_SIGNATURE,
    LEAF_INDEX_SIGNATURE,
    LF_LH_SK_ELEMENT,
    REGF_HEADER,
    REGF_HEADER_SIZE,
    SECURITY_DESCRIPTOR,
    SECURITY_KEY,
    SID,
    VALUE_KEY,
    VALUE_TYPE_ENUM,
)
from regipy.utils import (
    MAX_LEN,
    calculate_xor32_checksum,
    convert_wintime,
    identify_hive_type,
    trim_registry_data_for_error_msg,
    try_decode_binary,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Struct layout constants (all derived from structs.py — do not guess)
#
# Two-phase parsing: for variable-length structs we read a small fixed
# preamble with struct.unpack_from, extract the length field, then issue
# a single _bytes_at call of exactly the right size.
#
# CM_KEY_NODE: 74-byte fixed header, key_name_string follows.
#   key_name_size (uint16) lives at byte offset 70 within the fixed header.
#
# VALUE_KEY: 20-byte fixed header, name follows.
#   name_size (uint16) lives at byte offset 2 within the fixed header.
#
# SECURITY_KEY: 20-byte fixed header, security_descriptor follows.
#   The call site skips the 4-byte cell-size int32 (+4 to security_key_offset)
#   so SECURITY_KEY starts at the "sk" signature.
#   security_descriptor_size (uint32) lives at byte offset 16.
#
# ACL header: 8 bytes total.
#   acl_size (uint16) lives at byte offset 2 — the total ACL byte length.
# ---------------------------------------------------------------------------

_NK_FIXED   = 74    # CM_KEY_NODE bytes before key_name_string
_NK_NAMEOFF = 70    # key_name_size offset within the fixed header

_VK_FIXED   = 20    # VALUE_KEY bytes before name
_VK_NAMEOFF = 2     # name_size offset within the fixed header

# SECURITY_KEY fixed header: sig(2)+reserved(2)+next(4)+prev(4)+refcnt(4) = 16
# +security_descriptor_size(4) = 20 total before security_descriptor data.
_SK_FIXED   = 20    # SECURITY_KEY bytes before security_descriptor
_SK_SDOFF   = 16    # security_descriptor_size offset within SECURITY_KEY

_ACL_SIZEOFF = 2    # acl_size offset within the 8-byte ACL header


def _bytes_at(mm: mmap.mmap, offset: int, length: int) -> bytes:
    """Return a copy of mm[offset : offset+length], clipped to the buffer end.

    Clipping means a short result rather than IndexError when the hive is
    truncated; Construct will raise StreamError on a short buffer, and
    callers already handle that.
    """
    end = min(offset + length, len(mm))
    return mm[offset:end]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Cell:
    """A single allocated cell within an HBin."""
    offset: int
    cell_type: str
    size: int


@dataclass
class VKRecord:
    """The parsed header and raw bytes of a registry value cell."""
    value_type: EnumIntegerString
    value_type_str: str
    value: bytes
    size: int = 0
    is_corrupted: bool = False


@dataclass
class LIRecord:
    data: bytes


@dataclass
class Value:
    name: str
    value: Union[str, int, bytes]
    value_type: str
    is_corrupted: bool = False


@dataclass
class Subkey:
    subkey_name: str
    path: str
    timestamp: dt.datetime
    values_count: int
    values: list[Value] = field(default_factory=list)
    actual_path: Optional[str] = None


# ---------------------------------------------------------------------------
# RIRecord
# ---------------------------------------------------------------------------

class RIRecord:
    header = None

    def __init__(self, mm: mmap.mmap, offset: int):
        """Parse an RI (index root) record.

        :param mm: full hive mmap
        :param offset: byte position immediately after the 2-byte 'ri' signature
        """
        raw_count = _bytes_at(mm, offset, 2)
        if len(raw_count) < 2:
            raise RegistryParsingException(f"Truncated RI record at offset {offset}")
        element_count = struct.unpack_from('<H', raw_count, 0)[0]
        self.header = INDEX_ROOT.parse(_bytes_at(mm, offset, 2 + element_count * 4))


# ---------------------------------------------------------------------------
# RegistryHive
# ---------------------------------------------------------------------------

class RegistryHive:
    CONTROL_SETS = [r"\ControlSet001", r"\ControlSet002"]

    def __init__(self, hive_path, hive_type=None, partial_hive_path=None):
        """
        :param hive_path: Path to the registry hive
        :param hive_type: Override hive type detection (required for partial hives)
        :param partial_hive_path: Registry path at which this partial hive begins
        """
        self.partial_hive_path = None
        self.hive_type = None

        self._f = open(hive_path, "rb")
        self._mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)

        self.header = REGF_HEADER.parse(_bytes_at(self._mm, 0, REGF_HEADER_SIZE))

        # Verify REGF checksum (XOR-32 of first 508 bytes).
        computed = calculate_xor32_checksum(_bytes_at(self._mm, 0, 508))
        if computed != self.header.checksum:
            logger.warning(
                f"REGF checksum mismatch in {hive_path}: "
                f"computed=0x{computed:08x}, stored=0x{self.header.checksum:08x}"
            )

        root_hbin = self.get_hbin_at_offset()
        root_hbin_cell = next(root_hbin.iter_cells())
        self.root = NKRecord(root_hbin_cell, self._mm)
        self.name = self.header.file_name

        if hive_type:
            if hive_type.lower() in SUPPORTED_HIVE_TYPES:
                self.hive_type = hive_type
            else:
                raise UnidentifiedHiveException(
                    f"{hive_type} is not a supported hive type: "
                    f"only the following are supported: {SUPPORTED_HIVE_TYPES}"
                )
        else:
            try:
                self.hive_type = identify_hive_type(self.name)
            except UnidentifiedHiveException:
                logger.info(f"Hive type for {hive_path} was not identified: {self.name}")

        if partial_hive_path:
            self.partial_hive_path = partial_hive_path

    def recurse_subkeys(
        self,
        nk_record=None,
        path_root=None,
        as_json=False,
        is_init=True,
        fetch_values=True,
    ):
        """Recursively yield every subkey and its values from nk_record downward."""
        if not nk_record:
            nk_record = self.root

        if nk_record.header.subkey_count:
            for subkey in nk_record.iter_subkeys():
                subkey_path = (
                    rf"{path_root}\{subkey.name}" if path_root else f"\\{subkey.name}"
                )

                if subkey.subkey_count:
                    yield from self.recurse_subkeys(
                        nk_record=subkey,
                        path_root=subkey_path,
                        as_json=as_json,
                        is_init=False,
                        fetch_values=fetch_values,
                    )

                values = []
                if fetch_values and subkey.values_count:
                    try:
                        if as_json:
                            values = [asdict(x) for x in subkey.iter_values(as_json=as_json)]
                        else:
                            values = list(subkey.iter_values(as_json=as_json))
                    except RegistryParsingException:
                        logger.exception(
                            f"Failed to parse hive value at path: "
                            f"{trim_registry_data_for_error_msg(path_root)}"
                        )

                ts = convert_wintime(subkey.header.last_modified)
                yield Subkey(
                    subkey_name=subkey.name,
                    path=subkey_path,
                    timestamp=ts.isoformat() if (as_json and ts is not None) else ts,
                    values=values,
                    values_count=subkey.values_count,
                    actual_path=(
                        f"{self.partial_hive_path}{subkey_path}"
                        if self.partial_hive_path else None
                    ),
                )

        if is_init:
            values = []
            if nk_record.values_count:
                try:
                    if as_json:
                        values = [asdict(x) for x in nk_record.iter_values(as_json=as_json)]
                    else:
                        values = list(nk_record.iter_values(as_json=as_json))
                except RegistryParsingException as ex:
                    logger.exception(
                        f"Failed to parse hive value at path: "
                        f"{trim_registry_data_for_error_msg(path_root)}: {ex}"
                    )
                    values = []

            ts = convert_wintime(nk_record.header.last_modified)
            subkey_path = path_root or "\\"
            yield Subkey(
                subkey_name=nk_record.name,
                path=subkey_path,
                timestamp=ts.isoformat() if as_json else ts,
                values=values,
                values_count=len(values),
                actual_path=(
                    f"{self.partial_hive_path}\\{subkey_path}"
                    if self.partial_hive_path else None
                ),
            )

    def get_hbin_at_offset(self, offset=0):
        """Return the HBin at `offset` bytes from the start of hive-bin data."""
        return HBin(self._mm, REGF_HEADER_SIZE + offset)

    def get_key(self, key_path):
        if self.partial_hive_path:
            if key_path.startswith(self.partial_hive_path):
                key_path = key_path.partition(self.partial_hive_path)[-1]
            else:
                raise RegistryKeyNotFoundException(
                    f"Did not find subkey at {key_path}, because this is a partial hive"
                )

        logger.debug(f"Getting key: {key_path}")

        if key_path == "\\":
            return self.root

        if "\\" in key_path:
            key_path_parts = key_path.split("\\")[1:]
        else:
            key_path_parts = [key_path]

        previous_key_name = []
        subkey = self.root.get_subkey(key_path_parts.pop(0), raise_on_missing=False)

        if not subkey:
            raise RegistryKeyNotFoundException(f"Did not find subkey at {key_path}")

        if not key_path_parts:
            return subkey

        for path_part in key_path_parts:
            new_path = "\\".join(previous_key_name)
            previous_key_name.append(subkey.name)
            subkey = subkey.get_subkey(path_part, raise_on_missing=False)
            if not subkey:
                raise RegistryKeyNotFoundException(f"Did not find {path_part} at {new_path}")

        return subkey

    def get_control_sets(self, registry_path):
        """Return the list of control-set-prefixed paths present in the hive."""
        found_control_sets = []
        for cs in self.CONTROL_SETS:
            try:
                found_control_sets.append(self.get_key(cs))
            except RegistryKeyNotFoundException:
                continue

        result = [rf"\{subkey.name}\{registry_path}" for subkey in found_control_sets]
        logger.debug(f"Found control sets: {result}")
        return result


# ---------------------------------------------------------------------------
# HBin
# ---------------------------------------------------------------------------

class HBin:
    def __init__(self, mm: mmap.mmap, abs_offset: int):
        """
        :param mm: full hive mmap
        :param abs_offset: absolute byte position of this HBin's first byte
        """
        self._mm = mm
        self.header = HBIN_HEADER.parse(_bytes_at(mm, abs_offset, HBIN_HEADER.sizeof()))
        self._cells_start = abs_offset + HBIN_HEADER.sizeof()
        self._cells_end = abs_offset + self.header.size

    def iter_cells(self):
        """Yield each allocated Cell within this HBin.

        A zero cell size is skipped with a warning rather than terminating the
        entire scan, so a single corrupt byte does not silence all cells after it.
        """
        pos = self._cells_start
        mm = self._mm

        while pos < self._cells_end:
            if pos + 4 > len(mm):
                break  # truncated hive
            hbin_cell_size = struct.unpack_from('<i', mm, pos)[0]
            pos += 4

            if hbin_cell_size == 0:
                logger.warning(f"Zero cell size at hive offset {pos - 4}; skipping 8 bytes")
                pos += 4   # minimum advance to prevent infinite loop
                continue

            if hbin_cell_size >= 0:
                pos += max(hbin_cell_size - 4, 0)
                continue

            # Allocated cell.
            payload_size = (-hbin_cell_size) - 4

            if pos + 2 > len(mm):
                break
            cell_type = mm[pos:pos+2].decode('ascii', errors='replace')
            pos += 2

            data_size = payload_size - 2
            yield Cell(cell_type=cell_type, offset=pos, size=data_size)
            pos += data_size


# ---------------------------------------------------------------------------
# NKRecord
# ---------------------------------------------------------------------------

class NKRecord:
    """The NKRecord represents a Name Key entry (cell type 'nk')."""

    def __init__(self, cell: Cell, mm: mmap.mmap):
        """
        :param cell: Cell descriptor with the byte offset of the NK data
        :param mm: full hive mmap
        """
        self._mm = mm

        if cell.offset + _NK_FIXED > len(mm):
            raise RegistryParsingException(
                f"NK record truncated at offset {cell.offset}"
            )
        name_size = struct.unpack_from('<H', mm, cell.offset + _NK_NAMEOFF)[0]
        self.header = CM_KEY_NODE.parse(
            _bytes_at(mm, cell.offset, _NK_FIXED + name_size)
        )

        if self.header.flags.KEY_COMP_NAME:
            self.name = self.header.key_name_string.decode("ascii", errors="replace")
        else:
            self.name = self.header.key_name_string.decode("utf-16-le", errors="replace")
            logger.debug(f'Unicode key name identified: "{self.name}"')

        self.subkey_count = self.header.subkey_count
        self.values_count = self.header.values_count
        self.volatile_subkeys_count = self.header.volatile_subkey_count

    def get_subkey(self, key_name, raise_on_missing=True):
        if not self.subkey_count and raise_on_missing:
            raise NoRegistrySubkeysException(f"No subkeys for {self.header.key_name_string}")

        for subkey in self.iter_subkeys():
            if not isinstance(subkey, NKRecord):
                raise RegipyGeneralException(f"Unknown record type: {subkey}")
            if subkey.name.upper() == key_name.upper():
                return subkey

        if raise_on_missing:
            raise NoRegistrySubkeysException(f"No subkey {key_name} for {self.header.key_name_string}")

    def iter_subkeys(self):
        """Yield NKRecord instances for every direct subkey of this key."""
        if not self.header.subkey_count:
            return None

        mm = self._mm
        target_offset = REGF_HEADER_SIZE + 4 + self.header.subkeys_list_offset

        signature = _bytes_at(mm, target_offset, 2)

        if signature in [HASH_LEAF_SIGNATURE, FAST_LEAF_SIGNATURE, LEAF_INDEX_SIGNATURE]:
            yield from self._parse_subkeys(mm, target_offset + 2, signature=signature)

        elif signature == INDEX_ROOT_SIGNATURE:
            ri_record = RIRecord(mm, target_offset + 2)
            for element in ri_record.header.elements:
                element_offset = REGF_HEADER_SIZE + 4 + element.subkey_list_offset
                yield from self._parse_subkeys(mm, element_offset)

    @staticmethod
    def _parse_subkeys(mm: mmap.mmap, offset: int, signature: bytes = None):
        """Parse an LF, LH, or LI subkey list and yield NKRecord instances."""
        if signature is None:
            signature = _bytes_at(mm, offset, 2)
            offset += 2

        raw_count = _bytes_at(mm, offset, 2)
        if len(raw_count) < 2:
            raise RegistryParsingException(f"Truncated subkey list at offset {offset}")
        element_count = struct.unpack_from('<H', raw_count, 0)[0]

        if signature in [HASH_LEAF_SIGNATURE, FAST_LEAF_SIGNATURE]:
            subkeys = LF_LH_SK_ELEMENT.parse(_bytes_at(mm, offset, 2 + element_count * 8))
        elif signature == LEAF_INDEX_SIGNATURE:
            subkeys = INDEX_LEAF.parse(_bytes_at(mm, offset, 2 + element_count * 4))
        else:
            raise RegistryParsingException(
                f"Expected a known signature, got: {signature} at offset {offset}"
            )

        for subkey in subkeys.elements:
            nk_cell = Cell(
                cell_type="nk",
                offset=REGF_HEADER_SIZE + subkey.key_node_offset + 6,
                size=0,
            )
            yield NKRecord(cell=nk_cell, mm=mm)

    @staticmethod
    def read_value(vk, mm: mmap.mmap) -> VKRecord:
        """Read the raw data bytes for a parsed VALUE_KEY record.

        When data_size has the high bit set the value is stored inline in the
        data_offset field itself. An empty bytes object is returned; callers
        check the flag and use vk.data_offset directly.
        """
        if vk.data_size >= 0x80000000:
            data = b""
        else:
            data_off = REGF_HEADER_SIZE + 4 + vk.data_offset
            data = mm[data_off : data_off + vk.data_size]

        return VKRecord(
            value_type=vk.data_type,
            value_type_str=str(vk.data_type),
            value=data,
            size=vk.data_size,
        )

    @staticmethod
    def _parse_indirect_block(mm: mmap.mmap, value: VKRecord) -> bytes:
        """Reassemble a big-data block from its segment list."""
        big_data = BIG_DATA_BLOCK.parse(value.value)
        seg_list_off = REGF_HEADER_SIZE + big_data.offset_to_list_of_segments

        chunks = []
        remaining = value.size
        for i in range(big_data.number_of_segments):
            if remaining <= 0:
                break
            ptr_off = seg_list_off + i * 4
            if ptr_off + 4 > len(mm):
                break
            data_segment_offset = struct.unpack_from('<I', mm, ptr_off)[0]

            seg_data_off = REGF_HEADER_SIZE + 4 + data_segment_offset
            chunk_size = min(0x3FD8, remaining)
            chunk = mm[seg_data_off : seg_data_off + chunk_size]
            chunks.append(chunk)
            remaining -= len(chunk)
            if len(chunk) < chunk_size:
                break

        return b"".join(chunks)

    def iter_values(self, as_json=False, max_len=MAX_LEN, trim_values=True):
        """Yield a Value for each value stored on this key."""
        if not self.values_count:
            return

        mm = self._mm
        vk_list_off = REGF_HEADER_SIZE + 4 + self.header.values_list_offset

        for i in range(self.values_count):
            is_corrupted = False

            ptr_off = vk_list_off + i * 4
            if ptr_off + 4 > len(mm):
                raise RegistryParsingException(f"VK list truncated at {ptr_off}")
            vk_offset = struct.unpack_from('<I', mm, ptr_off)[0]

            actual_vk_off = REGF_HEADER_SIZE + 4 + vk_offset
            # Bounds-check before dereference.
            if actual_vk_off >= len(mm):
                logger.error(
                    f"VK pointer 0x{vk_offset:08x} at index {i} is outside hive bounds; "
                    f"stopping value iteration"
                )
                return

            if actual_vk_off + _VK_FIXED > len(mm):
                logger.error(f"VK preamble truncated at {actual_vk_off}")
                return
            name_size = struct.unpack_from('<H', mm, actual_vk_off + _VK_NAMEOFF)[0]

            try:
                vk = VALUE_KEY.parse(_bytes_at(mm, actual_vk_off, _VK_FIXED + name_size))
            except (ConstError, StreamError):
                logger.error(
                    f"Could not parse VK at {actual_vk_off}, "
                    f"registry hive is probably corrupted."
                )
                return

            value = self.read_value(vk, mm)

            if vk.name_size == 0:
                value_name = "(default)"
            elif vk.flags.VALUE_COMP_NAME:
                value_name = vk.name.decode("ascii", errors="replace")
            else:
                value_name = vk.name.decode("utf-16-le", errors="replace")
                logger.debug(f'Unicode value name identified: "{value_name}"')

            # DEVPROP values (dtype > 0xFFFF0000) use a different type namespace
            # from REG_*. Extract the base type via VALUE_TYPE_ENUM for logging and
            # dispatch. Types whose base resolves to a parseable REG_* name are
            # handled by the normal dispatch branches below — DEVPROP_TYPE_FILETIME
            # (0x10 = REG_FILETIME) is a real 8-byte FILETIME and is handled
            # correctly. The REG_FILETIME branch below guards against inline/short
            # data so no crash occurs.
            if int(vk.data_type) > 0xFFFF0000:
                data_type = VALUE_TYPE_ENUM.parse(Int32ul.build(int(vk.data_type) & 0xFFFF))
                logger.info(
                    f"Value at {hex(actual_vk_off)} contains "
                    f"DEVPROP structure of type {data_type} "
                    f"(raw dtype=0x{int(vk.data_type):08x})"
                )
            elif int(vk.data_type) == 0x200000:
                logger.info(f"Skipped unknown data type value at {actual_vk_off}")
                continue
            else:
                data_type = str(vk.data_type)

            # --- REG_SZ / REG_EXPAND_SZ ---
            # "REG_EXPAND" removed — VALUE_TYPE_ENUM never produces that string.
            # Inline REG_SZ: data_offset holds up to 4 raw bytes of string data;
            # pack and slice to effective_size before decoding (26,051 inline
            # REG_SZ values in the test corpus). No VKRecord mutation.
            if data_type in ["REG_SZ", "REG_EXPAND_SZ"]:
                if vk.data_size >= 0x80000000:
                    effective_size = vk.data_size & 0x7FFFFFFF
                    inline_bytes = struct.pack('<I', vk.data_offset)[:effective_size]
                    actual_value = try_decode_binary(inline_bytes, as_json=as_json, trim_values=trim_values)
                elif vk.data_size > 0x3FD8 and value.value[:2] == b"db":
                    data = self._parse_indirect_block(mm, value)
                    actual_value = try_decode_binary(data, as_json=as_json, trim_values=trim_values)
                else:
                    actual_value = try_decode_binary(value.value, as_json=as_json, trim_values=trim_values)

            elif data_type in ["REG_BINARY", "REG_NONE"]:
                if vk.data_size >= 0x80000000:
                    actual_value = vk.data_offset
                elif vk.data_size > 0x3FD8 and value.value[:2] == b"db":
                    try:
                        actual_value = self._parse_indirect_block(mm, value)
                        actual_value = (
                            try_decode_binary(actual_value, as_json=True, trim_values=trim_values)
                            if as_json else actual_value
                        )
                    except ConstError:
                        logger.error(f"Bad indirect block at {actual_vk_off}")
                        is_corrupted = True
                        actual_value = b""
                else:
                    actual_value = (
                        binascii.b2a_hex(value.value).decode()[:max_len]
                        if trim_values else value.value
                    )

            elif data_type == "REG_DWORD":
                actual_value = (
                    vk.data_offset if vk.data_size >= 0x80000000
                    else Int32ul.parse(value.value)
                )

            elif data_type == "REG_QWORD":
                # A QWORD is 8 bytes; inline storage holds at most 4. Inline flag
                # on a QWORD is physically impossible on genuine hives but can appear
                # on crafted or corrupted ones.
                if vk.data_size >= 0x80000000:
                    logger.warning(
                        f"REG_QWORD at {hex(actual_vk_off)} has inline flag set "
                        f"(impossible for 8-byte type); preserving data_offset"
                    )
                    is_corrupted = True
                    actual_value = vk.data_offset
                else:
                    actual_value = Int64ul.parse(value.value)

            elif data_type == "REG_MULTI_SZ":
                parsed_value = GreedyRange(CString("utf-16-le")).parse(value.value)
                actual_value = [x for x in parsed_value if x]

            elif data_type in ["REG_RESOURCE_REQUIREMENTS_LIST", "REG_RESOURCE_LIST"]:
                actual_value = (
                    binascii.b2a_hex(value.value).decode()[:max_len]
                    if trim_values else value.value
                )

            elif data_type == "REG_FILETIME":
                # Guards against inline storage (value.value == b"") and truncated
                # data. Also handles DEVPROP_TYPE_FILETIME (0xffff0010) which
                # naturally resolves here and contains a real 8-byte FILETIME.
                if len(value.value) < 8:
                    logger.warning(
                        f"REG_FILETIME at {hex(actual_vk_off)} has {len(value.value)} "
                        f"bytes (need 8); marking corrupted"
                    )
                    is_corrupted = True
                    actual_value = None
                else:
                    actual_value = convert_wintime(Int64ul.parse(value.value[:8]), as_json=as_json)

            elif data_type == "REG_DWORD_BIG_ENDIAN":
                if len(value.value) >= 4:
                    actual_value = struct.unpack('>I', value.value[:4])[0]
                else:
                    is_corrupted = True
                    actual_value = None

            elif data_type == "REG_LINK":
                actual_value = value.value.decode("utf-16-le", errors="replace")

            elif data_type == "REG_FULL_RESOURCE_DESCRIPTOR":
                actual_value = (
                    binascii.b2a_hex(value.value).decode()[:max_len]
                    if trim_values else value.value
                )

            else:
                # For unrecognised types with the inline flag, value.value is b""
                # (set by read_value). Return data_offset to preserve the payload
                # rather than silently discarding it via try_decode_binary(b"").
                # This covers SAM internal types (0x1f4–0x3e8) and layered key
                # types (0x0002xxxx / 0x0004xxxx).
                if vk.data_size >= 0x80000000:
                    logger.debug(
                        f"Inline unknown type 0x{int(vk.data_type):08x} at "
                        f"{hex(actual_vk_off)}; returning data_offset value"
                    )
                    actual_value = vk.data_offset
                else:
                    logger.debug(
                        f"Unrecognised data type 0x{int(vk.data_type):08x} at "
                        f"{hex(actual_vk_off)}; falling back to binary decode"
                    )
                    actual_value = try_decode_binary(value.value, as_json=as_json, trim_values=trim_values)

            yield Value(
                name=value_name,
                value_type=data_type,
                value=actual_value,
                is_corrupted=is_corrupted,
            )

    def get_value(
        self,
        value_name=DEFAULT_VALUE,
        as_json=False,
        raise_on_missing=False,
        case_sensitive=True,
    ):
        """Return the decoded payload of the named value, or None."""
        value_name = value_name if case_sensitive else value_name.lower()
        for value in self.iter_values(as_json=as_json, trim_values=False):
            v = value.name if case_sensitive else value.name.lower()
            if v == value_name:
                return value.value

        if raise_on_missing:
            raise RegistryValueNotFoundException(
                f"Did not find the value {value_name} on subkey {self.name}"
            )
        return None

    def get_values(self, as_json=False, trim_values=False):
        return list(self.iter_values(as_json=as_json, trim_values=trim_values))

    def get_security_key_info(self):
        """Return owner SID, group SID, DACL, and SACL for this key.

        Uses the consolidated SECURITY_KEY struct which starts at the "sk"
        signature. The call site adds +4 to security_key_offset to skip the
        cell-size int32 that precedes every cell in the hive.
        """
        mm = self._mm

        # +4 skips the cell_size int32; SECURITY_KEY starts at the "sk" signature.
        sec_off = REGF_HEADER_SIZE + 4 + self.header.security_key_offset

        # Two-phase parse: read _SK_SDOFF bytes to locate security_descriptor_size,
        # then issue a single exact-size read for the full struct.
        if sec_off + _SK_FIXED > len(mm):
            raise RegistryParsingException(f"Security key truncated at {sec_off}")
        sd_size = struct.unpack_from('<I', mm, sec_off + _SK_SDOFF)[0]
        security_key = SECURITY_KEY.parse(_bytes_at(mm, sec_off, _SK_FIXED + sd_size))
        security_descriptor = SECURITY_DESCRIPTOR.parse(security_key.security_descriptor)

        # Sub-structure offsets are relative to the start of the security
        # descriptor, which begins _SK_FIXED bytes into the SK record.
        sec_base = sec_off + _SK_FIXED

        # Compute actual SID sizes from the sub_authority_count field before
        # reading, rather than using a fixed 256-byte buffer.
        def _parse_sid_at(abs_off: int):
            if abs_off + 2 > len(mm):
                return None
            sub_count = struct.unpack_from('<B', mm, abs_off + 1)[0]
            sid_size = 8 + sub_count * 4
            return SID.parse(_bytes_at(mm, abs_off, sid_size))

        owner_raw = _parse_sid_at(sec_base + security_descriptor.owner)
        group_raw = _parse_sid_at(sec_base + security_descriptor.group)

        owner_sid = convert_sid(owner_raw) if owner_raw else None
        group_sid = convert_sid(group_raw) if group_raw else None

        def _read_acl(acl_off: int):
            """Parse ACL at acl_off, sizing the read from the ACL header."""
            if acl_off + 4 > len(mm):
                return None
            acl_size = struct.unpack_from('<H', mm, acl_off + _ACL_SIZEOFF)[0]
            return get_acls(BytesIO(_bytes_at(mm, acl_off, acl_size)))

        sacl_aces = None
        if security_descriptor.offset_sacl > 0:
            sacl_aces = _read_acl(sec_base + security_descriptor.offset_sacl)

        dacl_aces = None
        if security_descriptor.offset_dacl > 0:
            dacl_aces = _read_acl(sec_base + security_descriptor.offset_dacl)

        return {
            "owner": owner_sid,
            "group": group_sid,
            "dacl": dacl_aces,
            "sacl": sacl_aces,
        }

    def get_class_name(self) -> Optional[str]:
        """Return the key's class name, or None if the key has no class name.

        When class_name_size is 0 the class_name_offset is 0xFFFFFFFF (sentinel);
        reading from that offset is harmless (mmap clips to b"") but callers
        cannot distinguish 'no class name' from an actual empty string without
        this guard.
        """
        if self.header.class_name_size == 0:
            return None
        read_offset = REGF_HEADER_SIZE + 4 + self.header.class_name_offset
        return _bytes_at(
            self._mm, read_offset, self.header.class_name_size
        ).decode("utf-16-le", errors="replace")

    def __dict__(self):
        return {
            "name": self.name,
            "subkey_count": self.subkey_count,
            "value_count": self.values_count,
            "values": (
                {x["name"]: x["value"] for x in self.iter_values()}
                if self.values_count else None
            ),
            "subkeys": (
                {x["name"] for x in self.iter_subkeys()}
                if self.subkey_count else None
            ),
            "timestamp": convert_wintime(self.header.last_modified, as_json=True),
            "volatile_subkeys": self.volatile_subkeys_count,
        }
