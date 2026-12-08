import base64
import hashlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import publish as p


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        self.exe = bytearray(512)
        self.exe[:2] = b"MZ"
        struct.pack_into("<I", self.exe, 60, 256)
        self.exe[256:260] = b"PE\0\0"
        struct.pack_into("<H", self.exe, 260, 0x8664)
        struct.pack_into("<H", self.exe, 278, 0x0002)
        self.exe = bytes(self.exe)
        self.sha = hashlib.sha256(self.exe).hexdigest()

    def test_exact_artifact(self):
        f = io.BytesIO()
        with zipfile.ZipFile(f,"w") as z:
            z.writestr("Generator-Published-Runtime.exe", self.exe)
        self.assertEqual(p.get_candidate(f.getvalue(), self.sha), self.exe)
        with self.assertRaises(p.Halt):
            p.get_candidate(f.getvalue(), "0"*64)
        f = io.BytesIO()
        with zipfile.ZipFile(f,"w") as z:
            z.writestr("../Generator-Published-Runtime.exe", self.exe)
        with self.assertRaises(p.Halt):
            p.get_candidate(f.getvalue(), self.sha)

    def test_version_increment_and_trust(self):
        with tempfile.TemporaryDirectory() as d:
            test_key=Path(d)/"test-key"
            pem=p.openssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072")
            test_key.write_bytes(pem)
            actual = p.openssl("rsa","-in",str(test_key),"-noout","-modulus").strip().split(b"=",1)[1]
            fingerprint = hashlib.sha256(bytes.fromhex(actual.decode())).hexdigest()
            self.assertNotEqual(fingerprint,p.PROD_PUBLIC_MOD_SHA256)
            message = p.MAGIC + struct.pack("<ii",10,len(self.exe)) + self.exe
            sig=p.openssl("dgst","-sha256","-sign",str(test_key),stdin=p.PURPOSE+message)
            existing=b"GMU1:"+base64.b64encode(message+sig)+b"\n"
            result = p.signed_text(pem,fingerprint,existing,self.exe,11)
            self.assertEqual(p.decode_wired(result)[0],11)
            for pin, previous, rev in [
                ("0"*64,existing,11), (fingerprint,existing,10),
                (fingerprint,existing,12),
                (fingerprint,b"GMU1:"+base64.b64encode(message+bytes(384))+b"\n",11),
            ]:
                with self.assertRaises(p.Halt):
                    p.signed_text(pem,pin,previous,self.exe,rev)


if __name__=="__main__":
    unittest.main()
