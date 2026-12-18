"""HX SEALED HAND-OVER 1.0: secrets for a Windows device travel as data, never as script text.

The Windows tools and the Script Library type a runner into the agent's PowerShell session. Anything typed there, and
every script file PowerShell runs, is a script block: with Script Block Logging on (a Group Policy many sites turn on,
and one of HyperX RMM's own configuration checks), Windows writes its full text to the
Microsoft-Windows-PowerShell/Operational log (event 4104). A password, key or vault secret written into that text
would end up in the event log and in every SIEM that collects it.

So secrets never go into the text. The runner makes a one-time RSA key pair in memory and prints the public half;
the broker encrypts the values to it (RSA-OAEP wraps a fresh AES-256 key, AES-CBC carries the data) and sends the
result as plain input lines, which PowerShell reads as data and does not log. The runner decrypts them into
environment variables of its own process, starts the script's process (which inherits them), and clears them again
at once. The script reads them from its environment.

  tool_program(src, args)   a device tool's script and the environment to seal (its arguments as HX_TOOL_ARGS)
  seal(modulus, exponent, env) -> the text to send, for the public key the runner printed
  lines(text)               that text as console lines, ended by a line with a single "."
"""
import base64
import json
import os
import re

from cryptography.hazmat.primitives import hashes, padding as sympad
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ENV_MAX = 30000          # Windows allows 32,767 characters in one environment variable
LINE = 1000              # the same line width the broker uses for everything it types
NAME = re.compile(r'HX_[A-Z0-9_]{1,100}')
TOOL_ENV = 'HX_TOOL_ARGS'
# The tool's first line: its arguments from the environment, which is cleared before anything else runs.
TOOL_PREFIX = ("$hxA = [Environment]::GetEnvironmentVariable('HX_TOOL_ARGS', 'Process'); "
               "[Environment]::SetEnvironmentVariable('HX_TOOL_ARGS', $null, 'Process')\n")
# Argument names that carry a secret: such arguments are never typed in, even when they are too large to seal.
SECRET_FIELDS = ('password', 'pfx', 'pfx_password', 'key', 'secret', 'token')


class SealError(Exception):
    pass


def tool_program(src, args):
    """(script, env or None) for a Windows device tool. Arguments go sealed when they fit in one environment
    variable. Only arguments without a secret (a large file upload) may still be typed in as before."""
    payload = base64.b64encode(json.dumps(args).encode()).decode()
    if len(payload) <= ENV_MAX:
        return TOOL_PREFIX + src, {TOOL_ENV: payload}
    if any(args.get(k) for k in SECRET_FIELDS):
        raise SealError('The data for this device is too large to hand over sealed (%d characters, at most %d)' % (len(payload), ENV_MAX))
    return "$hxA = '" + payload + "'\n" + src, None


def check_env(env):
    if not isinstance(env, dict) or not env:
        raise SealError('Nothing to seal')
    for k, v in env.items():
        if not isinstance(k, str) or not NAME.fullmatch(k):
            raise SealError('Invalid variable name for a sealed value')
        if not isinstance(v, str) or len(v) > ENV_MAX or '\x00' in v:
            raise SealError('A sealed value is too large or not text: ' + k)


def seal(modulus_b64, exponent_b64, env):
    """The runner's public key (Base64, big-endian, as .NET exports it) and the variables -> 'wrapped.ciphertext'."""
    check_env(env)
    try:
        n = int.from_bytes(base64.b64decode(modulus_b64, validate=True), 'big')
        e = int.from_bytes(base64.b64decode(exponent_b64, validate=True), 'big')
    except ValueError:
        raise SealError('The device sent an unreadable key')
    if n.bit_length() < 2048 or e not in (3, 65537):
        raise SealError('The device sent a key that is too weak')
    pub = rsa.RSAPublicNumbers(e, n).public_key()
    key, iv = os.urandom(32), os.urandom(16)
    pad = sympad.PKCS7(128).padder()
    data = pad.update(json.dumps(env).encode()) + pad.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(data) + enc.finalize()
    # OAEP with SHA-1: what every RSA provider of .NET Framework 4.6 (Windows PowerShell 5.1) can decrypt.
    wrapped = pub.encrypt(key + iv, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
    return base64.b64encode(wrapped).decode() + '.' + base64.b64encode(ct).decode()


def lines(text):
    return [text[i:i + LINE] for i in range(0, len(text), LINE)] + ['.']


# The PowerShell side, shared by script_runner.ps1 and device_tools_runner.ps1 (put in place of __SEALED_BLOCK__).
RUNNER_BLOCK = r'''
$sealed = @{}
if ('__SEALED__' -eq '1') {
    $rsa = [Security.Cryptography.RSA]::Create(); $rsa.KeySize = 2048
    try {
        $pub = $rsa.ExportParameters($false)
        [Console]::Out.WriteLine('[HXK' + $n + '|' + [Convert]::ToBase64String($pub.Modulus) + '|' + [Convert]::ToBase64String($pub.Exponent) + ']'); [Console]::Out.Flush()
        $sb = New-Object Text.StringBuilder
        while ($true) {
            $l = [Console]::In.ReadLine()
            if ($null -eq $l) { throw 'the sealed data did not arrive' }
            $l = $l.Trim()
            if ($l -eq '.') { break }
            if ($sb.Length -gt 200000) { throw 'the sealed data is too large' }
            $null = $sb.Append($l)
        }
        $parts = $sb.ToString().Split('.')
        $kv = $rsa.Decrypt([Convert]::FromBase64String($parts[0]), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA1)
        $aes = [Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
            $aes.Key = [byte[]]$kv[0..31]; $aes.IV = [byte[]]$kv[32..47]
            $ct = [Convert]::FromBase64String($parts[1])
            $pt = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
        } finally { $aes.Dispose(); [Array]::Clear($kv, 0, $kv.Length) }
        $obj = $utf8.GetString($pt) | ConvertFrom-Json
        [Array]::Clear($pt, 0, $pt.Length)
        foreach ($p in $obj.PSObject.Properties) {
            if ($p.Name -notmatch '^HX_[A-Z0-9_]{1,100}$') { throw 'invalid sealed variable name' }
            $sealed[$p.Name] = [string]$p.Value
        }
        $obj = $null; $sb = $null
    } finally { $rsa.Dispose() }
}
'''
# Around Start-Process: the variables exist in this process only while the child is created.
RUNNER_SET = "foreach ($k in $sealed.Keys) { [Environment]::SetEnvironmentVariable($k, $sealed[$k], 'Process') }"
RUNNER_CLEAR = "foreach ($k in @($sealed.Keys)) { [Environment]::SetEnvironmentVariable($k, $null, 'Process') }; $sealed = @{}"


def runner(text, sealed):
    """A runner's text with the sealed hand-over in place (on or off)."""
    return (text.replace('__SEALED_BLOCK__', RUNNER_BLOCK).replace('__SEALED_SET__', RUNNER_SET)
            .replace('__SEALED_CLEAR__', RUNNER_CLEAR).replace('__SEALED__', '1' if sealed else '0'))
