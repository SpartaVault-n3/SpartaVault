using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sparta.Core;

/// <summary>A newly created Hello key: its public key (X.509 SubjectPublicKeyInfo) and Windows' attestation of it.</summary>
public sealed record HelloKeyCreation(byte[] PublicKey, byte[] Attestation, byte[] CertificateChain);

/// <summary>
/// 1.1 D1 (Lead-Eng correction): independent verification of the TPM key attestation Windows returns for a new Windows
/// Hello key. KeyCredentialAttestationStatus.Success only says Windows produced an attestation; it is not proof Sparta
/// accepts. Sparta verifies, fail closed:
///   1. the AIK certificate chain builds to a pinned Microsoft TPM root, and the leaf is an AIK certificate (EKU 2.23.133.8.3);
///   2. the attestation blob (PCP key attestation, TPM 2.0) is signed by that AIK over the TPM's TPMS_ATTEST certify structure;
///   3. the certified key name equals nameAlg || H(public area) of the key in the blob, and that public area's RSA key equals
///      the enrollment key's public key: the attestation is about this key and no other;
///   4. the key's TPM attributes say it was generated inside the TPM and cannot leave it (fixedTPM, fixedParent,
///      sensitiveDataOrigin).
/// Not checked: revocation of the AIK certificate (offline by design) and attestation freshness (no caller nonce exists
/// in the KeyCredential API); both are recorded as limitations.
/// </summary>
internal static class HelloAttestation
{
    /// <summary>SHA-256 of the SubjectPublicKeyInfo of each accepted TPM attestation root (Microsoft TPM Root CA 2014).</summary>
    // Captured from the test device's attestation chain on December 18, 2026 (CN=Microsoft TPM Root Certificate Authority 2014,
    // O=Microsoft Corporation); see docs/HELLO-ATTESTATION-110.md.
    internal static readonly IReadOnlyCollection<string> MicrosoftTpmRoots = ["5EADFA0187A24EDB747B98523F89CF92D33EEB20EC81B9D0A31E170B73C2DBB2"];

    internal const string AikEku = "2.23.133.8.3";
    private const uint StatementMagic = 0x5453414B;      // 'KAST': KeyCredential key attestation statement (outer)
    private const uint KeyAttestationMagic = 0x5344414B; // 'KADS': PCP key attestation (inner)
    private const uint KeyBlobMagic = 0x4D504350;        // 'MPCP'
    private const uint TpmGenerated = 0xFF544347;
    private const ushort AttestCertify = 0x8017;
    private const ushort AlgRsa = 0x0001, AlgSha1 = 0x0004, AlgSha256 = 0x000B, AlgNull = 0x0010, AlgRsassa = 0x0014;
    private const uint FixedTpm = 0x00000002, FixedParent = 0x00000010, SensitiveDataOrigin = 0x00000020;

    public static string? Verify(HelloKeyCreation creation) => Verify(creation, MicrosoftTpmRoots, DateTimeOffset.UtcNow);

    /// <summary>Null when the attestation proves a TPM-protected key equal to the creation's public key; else the reason.</summary>
    internal static string? Verify(HelloKeyCreation creation, IReadOnlyCollection<string> trustedRoots, DateTimeOffset now)
    {
        try { return VerifyCore(creation, trustedRoots, now); }
        catch (Exception error) when (error is ArgumentException or CryptographicException or IndexOutOfRangeException or
            InvalidDataException or FormatException or OverflowException)
        { return "the attestation could not be read"; }
    }

    /// <summary>
    /// Checks the evidence in four steps, each of which the next relies on: the certificate chain ends at a pinned
    /// root, the certificate signed this statement, the statement answers this enrollment, and the key it names is the
    /// enrolled one.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5350",
        Justification = "The TPM names a key with the hash the key itself declares, which can be SHA-1. The signature and chain are checked separately.")]
    private static string? VerifyCore(HelloKeyCreation creation, IReadOnlyCollection<string> trustedRoots, DateTimeOffset now)
    {
        if (creation.Attestation is not { Length: > 28 } statement || creation.CertificateChain is not { Length: > 0 })
            return "no attestation";
        if (Unwrap(statement) is not { } blob) return "the attestation format is not recognized";

        // 1. The AIK chain to a pinned root.
        var certificates = LoadCertificates(creation.CertificateChain);
        try
        {
            // The AIK certificate is the one that issued none of the others.
            var leaves = certificates.Where(candidate => !certificates.Any(other => !ReferenceEquals(other, candidate) &&
                other.IssuerName.RawData.AsSpan().SequenceEqual(candidate.SubjectName.RawData))).ToArray();
            if (leaves.Length != 1) return "the attestation certificate chain is ambiguous";
            var aik = leaves[0];
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            foreach (var certificate in certificates)
            {
                if (trustedRoots.Contains(SpkiHash(certificate), StringComparer.OrdinalIgnoreCase)) chain.ChainPolicy.CustomTrustStore.Add(certificate);
                else chain.ChainPolicy.ExtraStore.Add(certificate);
            }
            if (chain.ChainPolicy.CustomTrustStore.Count == 0) return "the attestation does not lead to a trusted TPM root";
            if (!chain.Build(aik) || chain.ChainElements.Count < 2 ||
                !trustedRoots.Contains(SpkiHash(chain.ChainElements[^1].Certificate), StringComparer.OrdinalIgnoreCase))
                return "the attestation certificate chain is not valid";
            var usage = aik.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
            if (usage is null || !usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == AikEku))
                return "the attestation key is not a TPM attestation identity key";
            using var aikKey = aik.GetRSAPublicKey();
            if (aikKey is null) return "the attestation identity key is not RSA";

            // 2. The PCP key attestation blob (TPM 2.0) and its AIK signature.
            if (BinaryPrimitives.ReadUInt32LittleEndian(blob) != KeyAttestationMagic) return "the attestation format is not recognized";
            if (BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(4)) != 2) return "the attestation is not from a TPM 2.0";
            var header = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(8)));
            var attestLength = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(12)));
            var signatureLength = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(16)));
            var keyBlobLength = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(20)));
            if (header < 24 || checked(header + attestLength + signatureLength + keyBlobLength) != blob.Length)
                return "the attestation is malformed";
            var attest = blob.AsSpan(header, attestLength).ToArray();
            var signature = blob.AsSpan(header + attestLength, signatureLength).ToArray();
            var keyBlob = blob.AsSpan(header + attestLength + signatureLength, keyBlobLength);
            if (!AikSigned(aikKey, attest, signature)) return "the attestation signature does not verify";

            // TPMS_ATTEST (big-endian): magic, certify type, qualifiedSigner, extraData, clockInfo, firmwareVersion, certify name.
            var reader = new TpmReader(attest);
            if (reader.UInt32() != TpmGenerated || reader.UInt16() != AttestCertify) return "the attestation is not a TPM certify statement";
            reader.Sized();
            reader.Sized();
            reader.Skip(17 + 8);
            var certifiedName = reader.Sized().ToArray();

            // 3. The certified key: its public area, its name, and equality with the enrollment key.
            var magic = BinaryPrimitives.ReadUInt32LittleEndian(keyBlob);
            if (magic != KeyBlobMagic) return "the attested key blob is not recognized";
            var keyHeader = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(keyBlob[4..]));
            var publicLength = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(keyBlob[16..]));
            var publicArea = new TpmReader(keyBlob.Slice(keyHeader, publicLength).ToArray()).Sized().ToArray();
            var area = new TpmReader(publicArea);
            if (area.UInt16() != AlgRsa) return "the attested key is not RSA";
            var nameAlg = area.UInt16();
            var attributes = area.UInt32();
            area.Sized();
            if (area.UInt16() is var symmetric && symmetric != AlgNull) area.Skip(4);
            if (area.UInt16() is var scheme && scheme != AlgNull) area.Skip(2);
            area.UInt16();
            var exponent = area.UInt32();
            var modulus = area.Sized().ToArray();
            byte[] digest = nameAlg switch
            {
                AlgSha256 => SHA256.HashData(publicArea),
                AlgSha1 => SHA1.HashData(publicArea),
                _ => []
            };
            if (digest.Length == 0) return "the attested key uses an unsupported name algorithm";
            var name = new byte[2 + digest.Length];
            BinaryPrimitives.WriteUInt16BigEndian(name, nameAlg);
            digest.CopyTo(name, 2);
            if (!CryptographicOperations.FixedTimeEquals(name, certifiedName)) return "the attestation certifies a different key";

            using var enrolled = RSA.Create();
            enrolled.ImportSubjectPublicKeyInfo(creation.PublicKey, out _);
            var parameters = enrolled.ExportParameters(false);
            var expectedExponent = exponent == 0 ? 65537u : exponent;
            if (!parameters.Modulus!.AsSpan().SequenceEqual(modulus) ||
                BigEndianValue(parameters.Exponent!) != expectedExponent)
                return "the attested key is not the Windows Hello key";

            // 4. Generated in the TPM and bound to it.
            if ((attributes & (FixedTpm | FixedParent | SensitiveDataOrigin)) != (FixedTpm | FixedParent | SensitiveDataOrigin))
                return "the attested key can leave the TPM or was not generated in it";
            return null;
        }
        finally { foreach (var certificate in certificates) certificate.Dispose(); }
    }

    /// <summary>
    /// The PCP key attestation inside Windows' statement: magic 'KAST', version 1, platform 2 (TPM 2.0), header size, then
    /// lengths of the identity binding, the key attestation and the AIK opaque part, which must add up to the buffer. The
    /// identity binding and AIK opaque parts are not used (the AIK is identified by its certificate). Null if malformed.
    /// </summary>
    internal static byte[]? Unwrap(byte[] statement)
    {
        if (statement.Length < 28 || BinaryPrimitives.ReadUInt32LittleEndian(statement) != StatementMagic ||
            BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(4)) != 1 ||
            BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(8)) != 2) return null;
        var header = (long)BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(12));
        var binding = (long)BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(16));
        var attestation = (long)BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(20));
        var opaque = (long)BinaryPrimitives.ReadUInt32LittleEndian(statement.AsSpan(24));
        if (header < 28 || attestation < 24 || header + binding + attestation + opaque != statement.Length) return null;
        return statement.AsSpan((int)(header + binding), (int)attestation).ToArray();
    }

    /// <summary>Structure of an attestation statement (public values only), for the device evidence report.</summary>
    internal static IReadOnlyDictionary<string, string> Describe(byte[] statement)
    {
        var result = new Dictionary<string, string>();
        try
        {
            result["statement"] = $"magic=0x{BinaryPrimitives.ReadUInt32LittleEndian(statement):X8} length={statement.Length}";
            var blob = Unwrap(statement) ?? throw new InvalidDataException();
            string Hex(uint value) => "0x" + value.ToString("X8");
            result["length"] = blob.Length.ToString();
            result["magic"] = Hex(BinaryPrimitives.ReadUInt32LittleEndian(blob));
            result["platform"] = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(4)).ToString();
            var header = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(8));
            var attestLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(12));
            var signatureLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(16));
            var keyBlobLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(20));
            result["header"] = $"{header} attest={attestLength} signature={signatureLength} keyBlob={keyBlobLength}";
            var attest = new TpmReader(blob.AsSpan(header, attestLength).ToArray());
            result["attest"] = $"magic={Hex(attest.UInt32())} type=0x{attest.UInt16():X4}";
            var signature = blob.AsSpan(header + attestLength, signatureLength);
            result["signature_prefix"] = Convert.ToHexString(signature[..Math.Min(6, signature.Length)]);
            var keyBlob = blob.AsSpan(header + attestLength + signatureLength, keyBlobLength);
            var keyHeader = (int)BinaryPrimitives.ReadUInt32LittleEndian(keyBlob[4..]);
            result["key_blob"] = $"magic={Hex(BinaryPrimitives.ReadUInt32LittleEndian(keyBlob))} header={keyHeader} " +
                $"type={BinaryPrimitives.ReadUInt32LittleEndian(keyBlob[8..])} public={BinaryPrimitives.ReadUInt32LittleEndian(keyBlob[16..])}";
            var area = new TpmReader(new TpmReader(keyBlob[keyHeader..].ToArray()).Sized().ToArray());
            result["public_area"] = $"type=0x{area.UInt16():X4} nameAlg=0x{area.UInt16():X4} attributes={Hex(area.UInt32())}";
        }
        catch (Exception error) when (error is ArgumentException or InvalidDataException or IndexOutOfRangeException)
        {
            result["error"] = error.GetType().Name;
        }
        return result;
    }

    private static bool AikSigned(RSA aik, byte[] attest, byte[] signature)
    {
        // The PCP blob carries the raw RSASSA signature; a TPMT_SIGNATURE (alg, hash, size, bytes) is accepted too.
        var raw = signature;
        var hash = HashAlgorithmName.SHA256;
        if (signature.Length > 6 && BinaryPrimitives.ReadUInt16BigEndian(signature) == AlgRsassa &&
            BinaryPrimitives.ReadUInt16BigEndian(signature.AsSpan(4)) == signature.Length - 6)
        {
            hash = BinaryPrimitives.ReadUInt16BigEndian(signature.AsSpan(2)) == AlgSha1 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256;
            raw = signature[6..];
            return aik.VerifyData(attest, raw, hash, RSASignaturePadding.Pkcs1);
        }
        return aik.VerifyData(attest, raw, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) ||
               aik.VerifyData(attest, raw, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
    }

    private static uint BigEndianValue(byte[] value)
    {
        if (value.Length > 4) return 0;
        uint result = 0;
        foreach (var part in value) result = (result << 8) | part;
        return result;
    }

    internal static string SpkiHash(X509Certificate2 certificate) =>
        Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    /// <summary>The chain buffer is PKCS#7 or concatenated DER certificates.</summary>
    internal static List<X509Certificate2> LoadCertificates(byte[] buffer)
    {
        var result = new List<X509Certificate2>();
        var offset = 0;
        if (buffer.Length > 0 && buffer[0] == 0x30)
        {
            try
            {
                while (offset < buffer.Length)
                {
                    var length = DerLength(buffer, offset);
                    result.Add(X509CertificateLoader.LoadCertificate(buffer.AsSpan(offset, length)));
                    offset += length;
                }
                if (result.Count > 0) return result;
            }
            catch (CryptographicException) { foreach (var item in result) item.Dispose(); result.Clear(); }
        }
#pragma warning disable SYSLIB0057 // PKCS#7 bundle: no non-obsolete inbox loader for degenerate SignedData in this framework.
        var collection = new X509Certificate2Collection();
        collection.Import(buffer);
#pragma warning restore SYSLIB0057
        result.AddRange(collection);
        if (result.Count == 0) throw new InvalidDataException("No certificates.");
        return result;
    }

    private static int DerLength(byte[] buffer, int offset)
    {
        if (buffer[offset] != 0x30) throw new CryptographicException();
        int length = buffer[offset + 1], header = 2;
        if ((length & 0x80) != 0)
        {
            var count = length & 0x7F;
            if (count is 0 or > 4) throw new CryptographicException();
            length = 0;
            for (var index = 0; index < count; index++) length = checked((length << 8) | buffer[offset + 2 + index]);
            header += count;
        }
        if (checked(offset + header + length) > buffer.Length) throw new CryptographicException();
        return header + length;
    }

    /// <summary>
    /// Reads big-endian TPM structures. Each length comes from the data and is checked against what is left.
    /// </summary>
    private sealed class TpmReader(byte[] data)
    {
        private int position;
        public ushort UInt16() { var value = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(position, 2)); position += 2; return value; }
        public uint UInt32() { var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(position, 4)); position += 4; return value; }
        public void Skip(int count) { if (count < 0 || count > data.Length - position) throw new InvalidDataException(); position += count; }
        public ReadOnlySpan<byte> Sized()
        {
            var length = UInt16();
            if (length > data.Length - position) throw new InvalidDataException();
            var value = data.AsSpan(position, length);
            position += length;
            return value;
        }
    }
}
