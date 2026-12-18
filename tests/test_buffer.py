from aioquic.buffer import (
    Buffer,
    BufferReadError,
    BufferWriteError,
    BufferWriter,
    encode_uint_var,
    size_uint_var,
)

from .utils import TestCase


class BufferTest(TestCase):
    def test_capacity_negative(self) -> None:
        with self.assertRaisesMessage(ValueError, "negative count"):
            Buffer(capacity=-1)

    def test_capacity_zero(self) -> None:
        buf = Buffer(capacity=0)
        self.assertEqual(buf.capacity, 0)
        self.assertEqual(buf.data, b"")
        self.assertTrue(buf.eof())

    def test_data_slice(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.data_slice(0, 8), b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.data_slice(1, 3), b"\x07\x06")

        with self.assertRaises(BufferReadError):
            buf.data_slice(-1, 3)
        with self.assertRaises(BufferReadError):
            buf.data_slice(0, 9)
        with self.assertRaises(BufferReadError):
            buf.data_slice(1, 0)

    def test_pull_bytes(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_bytes(3), b"\x08\x07\x06")

    def test_pull_bytes_negative(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        with self.assertRaises(BufferReadError):
            buf.pull_bytes(-1)

    def test_pull_bytes_truncated(self) -> None:
        buf = Buffer(capacity=0)
        with self.assertRaises(BufferReadError):
            buf.pull_bytes(2)
        self.assertEqual(buf.tell(), 0)

    def test_pull_bytes_zero(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_bytes(0), b"")

    def test_pull_uint8(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_uint8(), 0x08)
        self.assertEqual(buf.tell(), 1)

    def test_pull_uint8_truncated(self) -> None:
        buf = Buffer(capacity=0)
        with self.assertRaises(BufferReadError):
            buf.pull_uint8()
        self.assertEqual(buf.tell(), 0)

    def test_pull_uint16(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_uint16(), 0x0807)
        self.assertEqual(buf.tell(), 2)

    def test_pull_uint16_truncated(self) -> None:
        buf = Buffer(capacity=1)
        with self.assertRaises(BufferReadError):
            buf.pull_uint16()
        self.assertEqual(buf.tell(), 0)

    def test_pull_uint32(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_uint32(), 0x08070605)
        self.assertEqual(buf.tell(), 4)

    def test_pull_uint32_truncated(self) -> None:
        buf = Buffer(capacity=3)
        with self.assertRaises(BufferReadError):
            buf.pull_uint32()
        self.assertEqual(buf.tell(), 0)

    def test_pull_uint64(self) -> None:
        buf = Buffer(data=b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.pull_uint64(), 0x0807060504030201)
        self.assertEqual(buf.tell(), 8)

    def test_pull_uint64_truncated(self) -> None:
        buf = Buffer(capacity=7)
        with self.assertRaises(BufferReadError):
            buf.pull_uint64()
        self.assertEqual(buf.tell(), 0)

    def test_push_bytes(self) -> None:
        buf = Buffer(capacity=3)
        buf.push_bytes(b"\x08\x07\x06")
        self.assertEqual(buf.data, b"\x08\x07\x06")
        self.assertEqual(buf.tell(), 3)

    def test_push_bytes_truncated(self) -> None:
        buf = Buffer(capacity=3)
        with self.assertRaises(BufferWriteError):
            buf.push_bytes(b"\x08\x07\x06\x05")
        self.assertEqual(buf.tell(), 0)

    def test_push_bytes_zero(self) -> None:
        buf = Buffer(capacity=3)
        buf.push_bytes(b"")
        self.assertEqual(buf.data, b"")
        self.assertEqual(buf.tell(), 0)

    def test_push_uint8(self) -> None:
        buf = Buffer(capacity=1)
        buf.push_uint8(0x08)
        self.assertEqual(buf.data, b"\x08")
        self.assertEqual(buf.tell(), 1)

    def test_push_uint8_truncated(self) -> None:
        buf = Buffer(capacity=0)
        with self.assertRaises(BufferWriteError):
            buf.push_uint8(0x08)
        self.assertEqual(buf.tell(), 0)

    def test_push_uint16(self) -> None:
        buf = Buffer(capacity=2)
        buf.push_uint16(0x0807)
        self.assertEqual(buf.data, b"\x08\x07")
        self.assertEqual(buf.tell(), 2)

    def test_push_uint16_truncated(self) -> None:
        buf = Buffer(capacity=1)
        with self.assertRaises(BufferWriteError):
            buf.push_uint16(0x0807)
        self.assertEqual(buf.tell(), 0)

    def test_push_uint32(self) -> None:
        buf = Buffer(capacity=4)
        buf.push_uint32(0x08070605)
        self.assertEqual(buf.data, b"\x08\x07\x06\x05")
        self.assertEqual(buf.tell(), 4)

    def test_push_uint32_truncated(self) -> None:
        buf = Buffer(capacity=3)
        with self.assertRaises(BufferWriteError):
            buf.push_uint32(0x08070605)
        self.assertEqual(buf.tell(), 0)

    def test_push_uint64(self) -> None:
        buf = Buffer(capacity=8)
        buf.push_uint64(0x0807060504030201)
        self.assertEqual(buf.data, b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(buf.tell(), 8)

    def test_push_uint64_truncated(self) -> None:
        buf = Buffer(capacity=7)
        with self.assertRaises(BufferWriteError):
            buf.push_uint64(0x0807060504030201)
        self.assertEqual(buf.tell(), 0)

    def test_seek(self) -> None:
        buf = Buffer(data=b"01234567")
        self.assertFalse(buf.eof())
        self.assertEqual(buf.tell(), 0)

        buf.seek(4)
        self.assertFalse(buf.eof())
        self.assertEqual(buf.tell(), 4)

        buf.seek(8)
        self.assertTrue(buf.eof())
        self.assertEqual(buf.tell(), 8)

        with self.assertRaises(BufferReadError):
            buf.seek(-1)
        self.assertEqual(buf.tell(), 8)
        with self.assertRaises(BufferReadError):
            buf.seek(9)
        self.assertEqual(buf.tell(), 8)


class BufferWriterTest(TestCase):
    def test_push_bytes(self) -> None:
        buf = BufferWriter()
        buf.push_bytes(b"\x08\x07")
        buf.push_bytes(b"\x06\x05\x04")
        self.assertEqual(buf, b"\x08\x07\x06\x05\x04")

    def test_push_bytes_zero(self) -> None:
        buf = BufferWriter()
        buf.push_bytes(b"")
        self.assertEqual(buf, b"")

    def test_push_uint8(self) -> None:
        buf = BufferWriter()
        buf.push_uint8(0x08)
        buf.push_uint8(0x07)
        self.assertEqual(buf, b"\x08\x07")

    def test_push_uint16(self) -> None:
        buf = BufferWriter()
        buf.push_uint16(0x0807)
        buf.push_uint16(0x0605)
        self.assertEqual(buf, b"\x08\x07\x06\x05")

    def test_push_uint32(self) -> None:
        buf = BufferWriter()
        buf.push_uint32(0x08070605)
        buf.push_uint32(0x04030201)
        self.assertEqual(buf, b"\x08\x07\x06\x05\x04\x03\x02\x01")

    def test_push_uint64(self) -> None:
        buf = BufferWriter()
        buf.push_uint64(0x0807060504030201)
        buf.push_uint64(0x1817161514131211)
        self.assertEqual(
            buf,
            b"\x08\x07\x06\x05\x04\x03\x02\x01\x18\x17\x16\x15\x14\x13\x12\x11",
        )

    def test_push_uint_var(self) -> None:
        buf = BufferWriter()
        buf.push_uint_var(37)
        buf.push_uint_var(15293)
        self.assertEqual(buf, b"\x25\x7b\xbd")


class UintVarTest(TestCase):
    def roundtrip(self, data: bytes, value: int) -> None:
        buf = Buffer(data=data)
        self.assertEqual(buf.pull_uint_var(), value)
        self.assertEqual(buf.tell(), len(data))

        buf = Buffer(capacity=8)
        buf.push_uint_var(value)
        self.assertEqual(buf.data, data)

        self.assertEqual(encode_uint_var(value), data)

    def test_uint_var(self) -> None:
        # 1 byte
        self.roundtrip(b"\x00", 0)
        self.roundtrip(b"\x01", 1)
        self.roundtrip(b"\x25", 37)
        self.roundtrip(b"\x3f", 63)

        # 2 bytes
        self.roundtrip(b"\x7b\xbd", 15293)
        self.roundtrip(b"\x7f\xff", 16383)

        # 4 bytes
        self.roundtrip(b"\x9d\x7f\x3e\x7d", 494878333)
        self.roundtrip(b"\xbf\xff\xff\xff", 1073741823)

        # 8 bytes
        self.roundtrip(b"\xc2\x19\x7c\x5e\xff\x14\xe8\x8c", 151288809941952652)
        self.roundtrip(b"\xff\xff\xff\xff\xff\xff\xff\xff", 4611686018427387903)

    def test_encode_uint_var_too_big(self) -> None:
        with self.assertRaisesMessage(
            ValueError, "Integer is too big for a variable-length integer"
        ):
            encode_uint_var(4611686018427387904)

    def test_pull_uint_var_truncated(self) -> None:
        buf = Buffer(capacity=0)
        with self.assertRaises(BufferReadError):
            buf.pull_uint_var()

        buf = Buffer(data=b"\xff")
        with self.assertRaises(BufferReadError):
            buf.pull_uint_var()

    def test_push_uint_var_too_big(self) -> None:
        buf = Buffer(capacity=8)
        with self.assertRaisesMessage(
            ValueError, "Integer is too big for a variable-length integer"
        ):
            buf.push_uint_var(4611686018427387904)

    def test_size_uint_var(self) -> None:
        self.assertEqual(size_uint_var(63), 1)
        self.assertEqual(size_uint_var(16383), 2)
        self.assertEqual(size_uint_var(1073741823), 4)
        self.assertEqual(size_uint_var(4611686018427387903), 8)

        with self.assertRaisesMessage(
            ValueError, "Integer is too big for a variable-length integer"
        ):
            size_uint_var(4611686018427387904)
