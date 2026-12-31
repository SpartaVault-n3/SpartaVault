using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Sparta.Core;

/// <summary>
/// 1.1 D1 checks: a synthetic TPM attestation in the layout Windows returns (PCP key attestation 'KADS', TPM 2.0 certify
/// statement, PCP key blob with TPM2B_PUBLIC), signed by a synthetic AIK under a synthetic root. Lets the production verifier
/// be tested positively and negatively without a TPM. Nothing here is trusted by the application: the root is pinned only
/// in the checks.
/// </summary>
internal sealed class SyntheticTpm : IDisposable
{
    public enum Flaw { None, OtherKey, BadSignature, Exportable, UntrustedRoot, NotAik, WrongMagic, Sha1Name, Truncated, NoChain }

    private readonly RSA rootKey = RSA.Create(2048), intermediateKey = RSA.Create(2048), aikKey = RSA.Create(2048);
    private readonly X509Certificate2 root, intermediate, aik, aikWithoutEku;
    private readonly RSA strangerKey = RSA.Create(2048);
    private readonly X509Certificate2 strangerRoot, strangerAik;

    public SyntheticTpm()
    {
        (root, intermediate, aik, aikWithoutEku) = Chain(rootKey, "CN=Synthetic TPM Root (checks only)");
        strangerRoot = SelfSigned(strangerKey, "CN=Synthetic TPM Root (checks only)");
        strangerAik = Issue(strangerRoot, strangerKey, aikKey, "CN=Synthetic AIK", ca: false, aikEku: true);
    }

    /// <summary>The pin the checks pass to the verifier.</summary>
    public string RootPin => HelloAttestation.SpkiHash(root);

    private (X509Certificate2, X509Certificate2, X509Certificate2, X509Certificate2) Chain(RSA rootRsa, string rootName)
    {
        var rootCertificate = SelfSigned(rootRsa, rootName);
        var intermediateCertificate = Issue(rootCertificate, rootRsa, intermediateKey, "CN=Synthetic TPM Intermediate", ca: true, aikEku: false);
        var leaf = Issue(intermediateCertificate, intermediateKey, aikKey, "CN=Synthetic AIK", ca: false, aikEku: true);
        var plain = Issue(intermediateCertificate, intermediateKey, aikKey, "CN=Synthetic AIK", ca: false, aikEku: false);
        return (rootCertificate, intermediateCertificate, leaf, plain);
    }

    private static X509Certificate2 SelfSigned(RSA key, string name)
    {
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    }

    private static X509Certificate2 Issue(X509Certificate2 issuer, RSA issuerKey, RSA subject, string name, bool ca, bool aikEku)
    {
        var request = new CertificateRequest(name, subject, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, true));
        if (aikEku) request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(HelloAttestation.AikEku)], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        var generator = X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1);
        var serial = RandomNumberGenerator.GetBytes(12);
        serial[0] &= 0x7F;
        return request.Create(issuer.SubjectName, generator, DateTimeOffset.UtcNow.AddHours(-12), DateTimeOffset.UtcNow.AddYears(2), serial);
    }

    /// <summary>The attestation Windows would return for <paramref name="key"/>, optionally with one flaw.</summary>
    public HelloKeyCreation Attest(RSA key, Flaw flaw = Flaw.None)
    {
        using var other = RSA.Create(2048);
        var certified = flaw == Flaw.OtherKey ? other : key;
        var attributes = 0x00000002u | 0x00000010u | 0x00000020u | 0x00000040u | 0x00040000u; // fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign
        if (flaw == Flaw.Exportable) attributes &= ~(0x00000002u | 0x00000010u);
        var parameters = certified.ExportParameters(false);
        var publicArea = Concat(U16(0x0001), U16(flaw == Flaw.Sha1Name ? (ushort)0x0004 : (ushort)0x000B), U32(attributes), U16(0),
            U16(0x0010), U16(0x0014), U16(0x000B), U16(2048), U32(0), Sized(parameters.Modulus!));
        var digest = flaw == Flaw.Sha1Name ? SHA1.HashData(publicArea) : SHA256.HashData(publicArea);
        var name = Concat(U16(flaw == Flaw.Sha1Name ? (ushort)0x0004 : (ushort)0x000B), digest);
        var attest = Concat(U32(0xFF544347), U16(0x8017), Sized(Concat(U16(0x000B), RandomNumberGenerator.GetBytes(32))), Sized([]),
            new byte[17], new byte[8], Sized(name), Sized(name));
        var signature = aikKey.SignData(attest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (flaw == Flaw.BadSignature) signature[^1] ^= 1;
        var tpm2bPublic = Sized(publicArea);
        const int keyHeader = 56;
        var keyBlob = new byte[keyHeader + tpm2bPublic.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(keyBlob, 0x4D504350);
        BinaryPrimitives.WriteUInt32LittleEndian(keyBlob.AsSpan(4), keyHeader);
        BinaryPrimitives.WriteUInt32LittleEndian(keyBlob.AsSpan(16), (uint)tpm2bPublic.Length);
        tpm2bPublic.CopyTo(keyBlob, keyHeader);
        var header = new byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(header, flaw == Flaw.WrongMagic ? 0x5344414Cu : 0x5344414Bu);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), 24);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), (uint)attest.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16), (uint)signature.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20), (uint)keyBlob.Length);
        var inner = Concat(header, attest, signature, keyBlob);
        // Windows' outer statement ('KAST', version 1, TPM 2.0), as captured from a real device.
        var outer = new byte[28];
        BinaryPrimitives.WriteUInt32LittleEndian(outer, 0x5453414B);
        BinaryPrimitives.WriteUInt32LittleEndian(outer.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(outer.AsSpan(8), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(outer.AsSpan(12), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(outer.AsSpan(20), (uint)inner.Length);
        var blob = Concat(outer, inner);
        if (flaw == Flaw.Truncated) blob = blob[..(blob.Length - 9)];
        var chain = flaw switch
        {
            Flaw.UntrustedRoot => Concat(strangerAik.RawData, strangerRoot.RawData),
            Flaw.NotAik => Concat(aikWithoutEku.RawData, intermediate.RawData, root.RawData),
            Flaw.NoChain => [],
            _ => Concat(aik.RawData, intermediate.RawData, root.RawData)
        };
        return new(key.ExportSubjectPublicKeyInfo(), blob, chain);
    }

    private static byte[] U16(ushort value) { var bytes = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(bytes, value); return bytes; }
    private static byte[] U32(uint value) { var bytes = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(bytes, value); return bytes; }
    private static byte[] Sized(byte[] value) => Concat(U16((ushort)value.Length), value);
    private static byte[] Concat(params byte[][] parts) => parts.SelectMany(part => part).ToArray();

    public void Dispose()
    {
        foreach (var item in new IDisposable[] { root, intermediate, aik, aikWithoutEku, strangerRoot, strangerAik, rootKey, intermediateKey, aikKey, strangerKey })
            item.Dispose();
    }
}
