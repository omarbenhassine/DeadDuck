"""Three tiny installers made with wixl and NSIS 3. All they hold is a line of text."""

import base64
import gzip
import importlib.util
import marshal
import struct
import zlib

COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"

# Has a file, a script, a start-up entry and two steps of its own.
MSI = gzip.decompress(
    base64.b64decode(
        """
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
fgdMgAqPgA4GTEIM4qChnsR1yx8ER7IXJQ7luI5HeOlMOpL8KLSV6K1ahaecG2/S7bAL2qAH+uFeGIT74CE4AQpEYQpP2iSc
hlk4B3NwHl6AC/AqLMAiv1ccLPazchXTt1Z2MySKlZl3fU9uY7knI/ezfC/Lg2y0y/NDLJ/IyspSjmblKTbL7Jxk+XRGns3I
57LyHLOOlV9Yyhcy8qvMcgvMeou49s5kXtL8dSXzkwWsnvldmCxKFidLkqXJsuSGpdblPdbuX56sSFYmV0fJy/jN1rBSIs2l
36u1rBzFWrgr6yt1rI6V7kN/zciavgPK8B4vx/unCu/tTRgfbsY7+ga4EW6CrXAz3AK34v10O3rdNqQDuGfvxDh1J9TCXXA3
etdulLgNI/NbsU897IEGaIQmaIYWaAUPj997IABB7HcAe5ocJ/YegCH8vg/pONwPDzCdLvS7EfgJettxGIMISh3AvrfBw6zX
GIyjty1vyUNN08ibgUfhJDwGp+Cn8DhHOQ1ncHy1WD+LHlcNT+Ion0KZc/A0PINyP4NnWXs1/BwlnkMb1MHzOE9ztM/Bi/AS
4PUFr8AveR+qdTdqCFxKLTgvON9yne5eTC24FwILzrdgEblzqUXXaZpTC1YOIC9wiWaYr7lU/X71+6n3Xa9TPvLmkvNYzmG/
ReeFANWJv1Q3JRMlcMk5m5pPoctTCc5fTC3WMJ0oO+86HVioRj6Wl1B6HtvnaUmzc9bEwTHMYT3dskhbUpdY77lqlHedNzOO
jKPULFAZ/KYc1MTGOFeDfJw11lHDAtUJT9Mx0nG7zrPRzlnjNm1Bx0X7mFys8zS/zneHI+lgp3ZljvLDeG88SKNZ8+Q/48jh
DvgxrWP9eHybx98e+fzNQd8bNKoq5vF+KZhvDvreKOexMl3zKjDfGvSdUY20mb8vbkC6EekmpK1IN/N/J7qVx9q301gN6Q6k
bUjbWSwCeLIBnm1mjF+LdBeX28VLSvRtsAeJvqfo332akDBUx/PO7OPJ6GuXJBYTAp6XgGcQvj2QDrA4B6CXxVjmW4dGO/1I
9yINIA3S9w+PZ+hb9tgqY/hfTAMY/akY+7kx+o9hqeEpbidtgXyHpYv60BOV5iv9Ayu8XiN9sMUsuwNdXVNSVHy486q0I2Df
fyvByfCd/N8er1fuSkEW/v7fiXvWgb/BBv4tSGKeWX+zp8Z7ZyD3/VvE8W+wgX93xt9bSoVGb2vPT/deE5p9reuYv8MG/m5+
lpjvt0F8bUxglpnvBdELT6BHaoxjYKSrImftVMvxrXQ9+HVI1xzW+g+IX0tXhd92dvpq/G2+W3wt/ohY47ve+W/l+Pk25t+K
FAUL/yPvt9LH/l97v5Fqu2qldt9lb62NdbiR4xfYwG/jPmDhNwiXc5x9Gr/QBn47P7uX2b9rYw6zp+ePiV9kA7+D30EmfoXv
qjQt1XY2ie+Kjb5/SZ6c8Itt4N/D79oM++c4e3rnmvglNvA7+d1s4pf5v5aaxGe8bYIm5r7/S23g712G/6L0ZeeXQmTvm9Ku
dZw/ZTbw9/FYxcR/VvynqIkRsS2nU7ic47ts4O/POP+6AxuEVt8/JE3auy78chv4XTxmM/GPS1+JEamtJ7f7p4zjV9jA7162
/jf77ha+llrXiV9pA9+7zP58/wfWh19lA98H6fdSd+DxrrB3j8+zTvyNNvAF7oM8/un8SmgXL0vrw99kA58eM9+4LHwzAsk1
/inh+NU28O9bdv5u8e0UdgTWi7/ZBv5x/obi/ifs8UHOyYr/ttjAvz/j/LPz/rPeMau9/yj/3z/+d7ofXPoPKDd6/wAqAAA=
"""
    )
)
# Packed as one piece, with wide letters.
# The program in front, which is the same in every NSIS installer, was left out.
NSIS = gzip.decompress(
    base64.b64decode(
        """
H4sIAAAAAAAC/2NgGAUjGTAB8ft9a+/5lebkFOenlXjmFZd84WNgWA6UiGVgaGBgqGKuET/clLiEIURBt+yPU4nNbs4tSdZm
Vd+f/pyzM9xQ7V714yAxMa5L2r8PzfSSOnL2m/+TSGv2na7cXfa9E70cl3wMNtiT+vBD/TtPPostLPJ3WJ2X3S1OZXPbHtr/
cX+J286rYprR6ql662J7JG+4RR+6UsK/s068dvP68jm+EyrmTl5yQGhmR6dBYLEIjy9Pas0k1Un2rL4mvW+v7l/k5q0kGPjM
YVrecSbWZ9FJ67/+2Pzr1nQPpylexy7pvbnG6tD/QW1+ap8G2/q9bBXJs67zt+tt/+K3R33t7GlCuzWvdHEdMglvahJLdp6S
X3dNdD3vtyfnVuzN8TxyQ8Nb0XeOjQir4oxDSfqrj9xdUKypIdJi422zXt1wMteW5oUWE9/FmxtYPZ7LrLU58ezrVda7GSTV
Xl5Li91x+N1632bTrCNxm+/YsywyrRCy/x9yzUx6s/sPUflThmxTi+etYFznslXpXZxr2OE5p++H7fzeN/eztFBN2PXs5geP
HgnPnx0Q+01sRmL54WrJaMXqnFkmp/9P5GLweNPJXPtgkZCNz7SpNisU58zzO7X2etQdT+bpXzR7l5y78ObMyqlVbFsOhuYs
sOxhVnExn7xguf7VFUKNPDIS9oJ3eLeL739Tx1zj4d/sLuosmV530sztzy6uxfd2KC6d3V/946B3y0Ee/fv6SZsOTY4Lzi+t
vML6T3wqG7vs8Zzr9yb8LXRe9iMjNuzHu+Sp5R92J6Q/PqfXF3rqy+nbRR1W/1+wtX4pDbdM2J6Uyr1b7+eurvys9ItPhJfp
PO1m3lwTNUPvlsrVz0lBted3PS9SiDjXr9l1dKdn5mlrHd0q+68trKsfv7FY3yD5WSSP83nXtPv3g7bX7xDeptm6zekl8/2/
hxOlns+vDAAANEQHUacEAAA=
"""
    )
)
# Packed piece by piece, with one byte for each letter.
NSIS_OLD = gzip.decompress(
    base64.b64decode(
        """
H4sIAAAAAAAC/2NgGAUjGTAB8ft9a+/5lebkFOenlXjmFZec5mBgqAZKuDMxNLwN2Zsn7Cggd1uFy+1dRYOvCKfSTTbNJQq+
LeccuYQYjwpmrnvwSNp69Zzyvr2WOeXsJlMUHB0dJ7M77GHwb3Bx5HzEKyAkGztjb/GG1pQ6La5PnsWbP2c+v71z585aHoav
Qk8K7ulGFzN8fmR/XvTPKaeD+2Mb7j+q4GJlLFB59/rjfOZ/hnYevOZH8v33+i+2qdxfuPvA1uUsyy2Oav5LnyOcfX4H97lu
24mrk963VJRXfPl3c/kl953uYSp7rJ2Lt144bfRx/ZG4/q9zd+4xN/5UVyl/d9uVzY7/d/UZZGZyy339naL2cJf9vYVFfKf4
pxjvv1HuZBfbfKr7TLqPhNZ5Y4MjN54oOvswbznJ6DYxi+dKI5+zyaqLgd59i1QzgqezN7r+X/Yuwkvl0/ctnJkTfsRl6Urt
U/45q2f/ZCkJq8L5nYvU+Az5O/gv7PKI3cV+O1PEkndrqhDfkzPfNBLfrP69+uzpcOnwBV8MgnOfmLDpG4hH8K5JiwnfkKkb
KZrU/mvjUZWLy5Yfamh2fTpxa+YZCa1Yj0V3G84qll1SKjxh9uLDF65i3eVvQmaEhEcteRB2qvDUKu/AjrBv2/lLZZI1tPsf
TcxSZLfyuqKnqX/pox2rmcx0V0Mp9amvS9RvvV4VtjZUO/LZHJVSvqtbaze9OeczI0l1ruVKq4TMxL1hdx23KW8/uHOBeEZw
eEr21bXzFLsrl11RnWl18nx20/SuMPmyu9N19fV/M+sezcg7xXxu3k/Dg0nxR/SmqU/++la/fubPlZaxk7+23bgmsrx+1uOJ
R/rTznzzfii+dNp7HmAyy0jNyclXKM8vyknheh13zw0AZjo+cXsEAAA=
"""
    )
)


def compiled(source: str, name: str = "app") -> bytes:
    """Python code as PyInstaller stores it."""
    return marshal.dumps(compile(source, f"{name}.py", "exec", dont_inherit=True))


def pyinstaller(scripts: dict[str, str], modules: dict[str, str]) -> bytes:
    """A program as PyInstaller makes it, without the part that starts it."""
    library, places = b"", []
    for name, source in modules.items():
        packed = zlib.compress(compiled(source, name))
        places.append((name, (0, 17 + len(library), len(packed))))
        library += packed
    head = b"PYZ\x00" + importlib.util.MAGIC_NUMBER + struct.pack(">I", 17 + len(library))
    pyz = head.ljust(17, b"\x00") + library + marshal.dumps(places)
    parts = [(name, b"s", compiled(source, name)) for name, source in scripts.items()]
    body, table = b"", b""
    for name, kind, content in [*parts, ("PYZ.pyz", b"z", pyz)]:
        packed = zlib.compress(content)
        label = name.encode() + b"\x00"
        about = (18 + len(label), len(body), len(packed), len(content), 1, kind)
        table += struct.pack(">IIIIBc", *about) + label
        body += packed
    length = len(body) + len(table) + 88
    end = struct.pack(">8s4I64s", COOKIE, length, len(body), len(table), 312, b"libpython3.12.so")
    return b"\x7fELF" + bytes(60) + body + table + end
