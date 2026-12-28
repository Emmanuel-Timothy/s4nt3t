import base64
import binascii
import bz2
import codecs
import gzip
import io
import lzma
import random
import struct
import tarfile
import time
import urllib.parse
import zipfile
import zlib

import pytest
from PIL import Image, PngImagePlugin

from s4nt3t import ctf

FLAG = "flag{p33l_th3_0n10n}"
PROSE = (
    "The old lighthouse keeper wrote a letter every evening and put it in a bottle. Nobody ever "
    "answered, but he liked to think that someone on the other side of the water would find them "
    "and know that he had been there. When the storm came in the winter he kept the light burning "
    "for three days and three nights, and every ship in the harbour came home."
)


def shift(text, by):
    return "".join(
        chr((ord(c) - base + by) % 26 + base)
        if c.isascii() and c.isalpha() and (base := 65 if c.isupper() else 97)
        else c
        for c in text
    )


def vigenere(text, key):
    out, at = [], 0
    for c in text:
        if c.isalpha():
            out.append(shift(c, ord(key[at % len(key)].lower()) - 97))
            at += 1
        else:
            out.append(c)
    return "".join(out)


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def zipped(files, comment=b""):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.comment = comment
    return out.getvalue()


def picture(size=(64, 64), mode="RGB"):
    rng = random.Random(7)
    channels = len(Image.new(mode, (1, 1)).getbands())
    return Image.frombytes(mode, size, rng.randbytes(size[0] * size[1] * channels))


def png(image, **options):
    out = io.BytesIO()
    image.save(out, "PNG", **options)
    return out.getvalue()


def solved(data, flag=FLAG, **options):
    result = ctf.solve(data if isinstance(data, bytes) else data.encode(), **options)
    assert flag in [f.text for f in result.flags], [f.text for f in result.possible]
    return result


ENCODINGS = {
    "nothing": FLAG,
    "base64": base64.b64encode(FLAG.encode()),
    "base64 without padding": base64.b64encode(FLAG.encode()).rstrip(b"="),
    "url-safe base64": base64.urlsafe_b64encode(b"\xff\xfe\xfb??>>" + FLAG.encode()),
    "wrapped base64": base64.encodebytes((PROSE + FLAG).encode()),
    "base32": base64.b32encode(FLAG.encode()),
    "base85": base64.b85encode(FLAG.encode()),
    "ascii85": base64.a85encode(FLAG.encode(), adobe=True),
    "hex": FLAG.encode().hex(),
    "spaced hex": FLAG.encode().hex(" "),
    "0x hex": " ".join(f"0x{b:02x}" for b in FLAG.encode()),
    "escaped hex": "".join(f"\\x{b:02x}" for b in FLAG.encode()),
    "binary": " ".join(f"{b:08b}" for b in FLAG.encode()),
    "joined binary": "".join(f"{b:08b}" for b in FLAG.encode()),
    "octal": " ".join(f"{b:03o}" for b in FLAG.encode()),
    "decimal": ", ".join(str(b) for b in FLAG.encode()),
    "one big number": str(int.from_bytes(FLAG.encode())),
    "url": "".join(f"%{b:02X}" for b in FLAG.encode()),
    "html": "".join(f"&#{b};" for b in FLAG.encode()),
    "unicode escapes": "".join(f"\\u{b:04x}" for b in FLAG.encode()),
    "utf-16": FLAG.encode("utf-16"),
    "quoted-printable": "=66=6C=61=67=7Bp33l_th3_0n10n=7D",
    "rot13": codecs.encode(FLAG, "rot13"),
    "atbash": "uozt{k33o_gs3_0m10m}",
    "reversed": FLAG[::-1],
    "zlib": zlib.compress(FLAG.encode()),
    "gzip": gzip.compress(FLAG.encode()),
    "bzip2": bz2.compress(FLAG.encode()),
    "xz": lzma.compress(FLAG.encode()),
    "single-byte xor": xor(FLAG.encode(), b"\x9c"),
    "xor in hex": xor(FLAG.encode(), b"K").hex(),
}


@pytest.mark.parametrize("name", ENCODINGS)
def test_one_layer(name):
    solved(ENCODINGS[name])


def test_rot47():
    solved("".join(chr(33 + (ord(c) - 33 + 47) % 94) for c in FLAG))


def test_rail_fence():
    rows = ["", "", ""]
    for i, c in enumerate(FLAG):
        rows[[0, 1, 2, 1][i % 4]] += c
    solved("".join(rows))


def test_base58():
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number, text = int.from_bytes(FLAG.encode()), ""
    while number:
        number, digit = divmod(number, 58)
        text = alphabet[digit] + text
    solved(text)


def test_affine():
    solved("".join(chr((5 * (ord(c) - 97) + 8) % 26 + 97) if c.isalpha() else c for c in FLAG))


def test_morse_has_no_braces_so_a_pattern_finds_it():
    text = "..-. .-.. .- --. / .--. . . .-.."
    assert "FLAG PEEL" in solved(text, "FLAG PEEL", flag_format=r"FLAG [A-Z]+").flags[0].text


def test_brainfuck():
    code = "".join("+" * ord(c) + ".[-]" for c in "flag{bf}")
    solved(code, "flag{bf}")


def test_zero_width_characters():
    bits = "".join(f"{b:08b}" for b in FLAG.encode())
    solved("Nothing to see" + "".join("\u200b" if b == "0" else "\u200c" for b in bits) + " here.")


def test_token_payload():
    head, body = (
        base64.urlsafe_b64encode(part).rstrip(b"=")
        for part in (b'{"alg":"HS256"}', f'{{"user":"{FLAG}"}}'.encode())
    )
    solved(head + b"." + body + b".c2lnbmF0dXJl")


def test_many_layers_are_named_in_order():
    data = FLAG.encode()
    data = codecs.encode(base64.b64encode(data).decode(), "rot13").encode().hex().encode()
    result = solved(base64.b32encode(gzip.compress(data)))
    steps = result.flags[0].steps
    assert [s.split(" ")[0] for s in steps] == ["Base32", "Gzip", "Hex", "ROT13", "Base64"]


def test_thirty_layers_of_base64():
    data = FLAG.encode()
    for _ in range(30):
        data = base64.b64encode(data)
    assert len(solved(data).flags[0].steps) == 30


def test_encoded_text_inside_other_text():
    solved(f"Dear player,\nthe token is {base64.b64encode(FLAG.encode()).decode()} so good luck!")


def test_repeating_xor_from_the_flag_format():
    text = b"picoCTF{r3p34t1ng_k3ys_l34k}"
    result = solved(xor(text, b"s3cr3t"), text.decode(), flag_format="picoCTF{...}")
    assert "s3cr3t" in result.flags[0].steps[-1]


def test_repeating_xor_from_letter_frequency():
    solved(xor((PROSE * 3 + FLAG).encode(), b"lighthouse").hex())


def test_vigenere_without_the_key():
    result = solved(vigenere(PROSE + " " + FLAG, "lemon"))
    assert "lemon" in result.flags[0].steps[-1].lower()


def test_vigenere_with_a_known_key():
    solved(vigenere(FLAG, "watermelon"), keys=["watermelon"])


def test_flag_format():
    text = "flag{wrong_event} ACME{the_right_one}"
    for given in ("ACME{...}", "ACME{}", "ACME", r"ACME\{\w+\}"):
        result = ctf.solve(text.encode(), flag_format=given)
        assert [f.text for f in result.flags] == ["ACME{the_right_one}"], given
    with pytest.raises(ctf.CtfError, match="flag format"):
        ctf.solve(b"x", flag_format="ACME[")


def test_an_unknown_format_is_only_possible():
    result = ctf.solve(base64.b64encode(b"N0PE{who_knows}"))
    assert result.flags == [] and result.possible[0].text == "N0PE{who_knows}"


def test_the_example_in_the_rules_is_not_a_flag():
    assert ctf.solve(b"Flags look like flag{...} or flag{xxxx}").flags == []


def test_it_stops_at_the_first_flag_unless_told_not_to():
    data = zipped(
        {"a.txt": "flag{decoy}", "b.bin": base64.b64encode(base64.b64encode(FLAG.encode()))}
    )
    assert FLAG not in [f.text for f in ctf.solve(data).flags]
    assert len(solved(data, keep_going=True).flags) == 2


def test_nested_files_keep_their_names():
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w:gz") as archive:
        info = tarfile.TarInfo("../../secret/note.txt")
        info.size = len(FLAG)
        archive.addfile(info, io.BytesIO(FLAG.encode()))
    result = solved(zipped({"inner.tgz": tar.getvalue()}))
    assert any("note.txt" in s for s in result.flags[0].steps)
    assert [f.name for f in result.files][:1] == ["inner.tgz"]


def test_a_zip_hidden_after_a_picture():
    solved(png(picture()) + zipped({"hidden.txt": FLAG}))


def test_picture_text_and_comments():
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", base64.b64encode(FLAG.encode()).decode(), zip=True)
    solved(png(picture(), pnginfo=info))
    out = io.BytesIO()
    picture().save(out, "JPEG", comment=codecs.encode(FLAG, "rot13").encode())
    solved(out.getvalue())
    exif = Image.Exif()
    exif[0x9C9C] = FLAG.encode("utf-16le")
    out = io.BytesIO()
    picture().save(out, "JPEG", exif=exif)
    solved(out.getvalue())


@pytest.mark.parametrize("mode,channels", [("RGB", (0, 1, 2)), ("RGB", (2,)), ("RGBA", (0, 1, 2))])
def test_hidden_pixel_bits(mode, channels):
    image = picture(mode=mode)
    pixels = bytearray(image.tobytes())
    width = len(image.getbands())
    places = [p + c for p in range(0, len(pixels), width) for c in channels]
    bits = "".join(f"{b:08b}" for b in b"the secret: " + FLAG.encode())
    for place, bit in zip(places, bits, strict=False):
        pixels[place] = pixels[place] & 0xFE | int(bit)
    solved(png(Image.frombytes(mode, image.size, bytes(pixels))))


def test_hidden_sound_bits():
    import wave

    bits = "".join(f"{b:08b}" for b in FLAG.encode() + b"\0")
    frames = bytearray(random.Random(1).randbytes(8000))
    for i, bit in enumerate(bits):
        frames[i] = frames[i] & 0xFE | int(bit)
    out = io.BytesIO()
    with wave.open(out, "wb") as sound:
        sound.setparams((1, 1, 8000, 0, "NONE", ""))
        sound.writeframes(bytes(frames))
    solved(out.getvalue())


def test_pdf_streams():
    stream = zlib.compress(b"BT (flag{p33l) Tj (_th3_0n10n}) Tj ET")
    solved(b"%PDF-1.4\n1 0 obj<<>>stream\n" + stream + b"\nendstream endobj\n%%EOF")


# "note.txt" holding FLAG, locked with ZipCrypto. The standard library can't write these.
def locked(password, name=b"note.txt", data=b"flag{p33l_th3_0n10n}"):
    table = []
    for i in range(256):
        for _ in range(8):
            i = i >> 1 ^ (0xEDB88320 if i & 1 else 0)
        table.append(i)
    keys = [0x12345678, 0x23456789, 0x34567890]

    def update(byte):
        keys[0] = keys[0] >> 8 ^ table[(keys[0] ^ byte) & 255]
        keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = keys[2] >> 8 ^ table[(keys[2] ^ keys[1] >> 24) & 255]

    for byte in password:
        update(byte)
    crc, body = binascii.crc32(data), bytearray()
    for byte in bytes(11) + bytes([crc >> 24]) + data:
        temp = (keys[2] | 2) & 0xFFFF
        body.append(byte ^ (temp * (temp ^ 1) >> 8 & 255))
        update(byte)
    sizes = struct.pack("<III", crc, len(body), len(data))
    head = b"PK\3\4" + struct.pack("<HHHHH", 20, 1, 0, 0, 33) + sizes
    head += struct.pack("<HH", len(name), 0) + name
    central = b"PK\1\2" + struct.pack("<HHHHHH", 20, 20, 1, 0, 0, 33) + sizes
    central += struct.pack("<HHHHHII", len(name), 0, 0, 0, 0, 0, 0) + name
    end = b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(central), len(head) + len(body), 0)
    return head + bytes(body) + central + end


def test_locked_archives():
    solved(locked(b"hunter42"), keys=["hunter42"])
    solved(zipped({"a.zip": locked(b"0ddW0rd!"), "z.txt": "the password is 0ddW0rd!"}))
    result = ctf.solve(locked(b"nobody knows this"))
    assert not result.flags and any("password" in n for n in result.notes)


def test_readable_text_is_offered_when_there_is_no_flag():
    result = ctf.solve(base64.b64encode(shift(PROSE, 9).encode()))
    assert not result.flags
    assert result.leads[0].text.startswith("The old lighthouse")


def test_formats_it_cannot_open_are_mentioned():
    result = ctf.solve(zipped({"x": b"7z\xbc\xaf\x27\x1c" + bytes(40)}))
    assert any("7z" in n for n in result.notes)


def test_huge_and_broken_input_ends_quickly():
    bomb = zipped({f"{i}": bytes(40_000_000) for i in range(12)})
    began = time.monotonic()
    result = ctf.solve(bomb, seconds=10)
    assert not result.flags and time.monotonic() - began < 25
    rng = random.Random(3)
    for magic in (
        b"PK\3\4",
        b"\x89PNG\r\n\x1a\n",
        b"\x1f\x8b\x08",
        b"%PDF-",
        b"\xff\xd8\xff",
        b"RIFF",
    ):
        ctf.solve(magic + rng.randbytes(3000), seconds=2)
    ctf.solve(b"", seconds=1)


def test_noise_has_no_flags():
    rng = random.Random(11)
    for size in (40, 400, 60_000):
        result = ctf.solve(rng.randbytes(size), seconds=6)
        assert (result.flags, result.possible, result.leads) == ([], [], [])


def test_plain_text_has_no_flags():
    assert ctf.solve(PROSE.encode(), seconds=6).flags == []


def test_url_encoding_inside_a_link():
    solved("https://a.example/?q=" + urllib.parse.quote(base64.b64encode(FLAG.encode()).decode()))


@pytest.mark.parametrize(
    "text",
    [
        "N0PE{who_knows}",
        "qzx{aaaa} and body{color:red}",
        "d41d8cd98f00b204e9800998ecf8427e",
        "TWFuIGlzIGRpc3Rpbmd1aXNoZWQsIG5vdCBvbmx5IGJ5IGhpcyByZWFzb24=",
        '{"id": 7, "name": "{x}", "tags": ["a", "b"]}',
        "xk{q8Zr_1mW0-pQ}",
        "72 101 108 108 111 32 119 111 114 108 100",
        "456a7c3896fba747d9eb5f9e3f808b1d09222195",
    ],
)
def test_ordinary_text_never_becomes_a_flag(text):
    result = ctf.solve(text.encode(), seconds=8, keep_going=True)
    assert result.flags == []
    assert all("XOR" not in " ".join(f.steps) for f in result.possible)


SPACED = {
    "decimal": "the numbers: 102 108 97 103 123 104 105 125",
    "binary": "decode this: " + " ".join(f"{b:08b}" for b in b"flag{hi}") + " ok?",
    "hex": "decode this: " + b"flag{hi}".hex(" "),
    "two halves": "one: ZmxhZ3todW1wdHk= and two: X2R1bXB0eX0hISEh",
}


@pytest.mark.parametrize("name", SPACED)
def test_spaced_and_split_codes_inside_a_sentence(name):
    solved(SPACED[name], "flag{humpty_dumpty}" if name == "two halves" else "flag{hi}")


def test_short_repeating_xor_of_plain_text():
    solved(xor(FLAG.encode(), b"ICE").hex())


def test_noise_before_a_flag_is_not_part_of_it():
    solved(b"\xff\x00S" + FLAG.encode() + b"\xfe")


def test_a_rotation_is_not_also_offered_as_vigenere():
    leads = ctf.solve(shift(PROSE, 4).encode()).leads
    assert [lead.steps for lead in leads] == [["ROT4 (undone)"]]
