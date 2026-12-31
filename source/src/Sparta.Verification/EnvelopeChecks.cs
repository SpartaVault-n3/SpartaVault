using System.Diagnostics;
using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

internal static partial class CoreChecks
{
    private static void CheckEnvelopeEncryption(string folder)
    {
        Require(ChaCha20Poly1305.IsSupported, "the Windows runtime must support the approved envelope");
        CheckRfc8439();
        var directory = Directory.CreateDirectory(Path.Combine(folder, "outer-protection")).FullName;
        var profile = Guid.NewGuid();
        var credentials = new MemoryCredentials();
        var envelope = LocalVaultEnvelope.Provision(directory, profile, credentials);
        var record = credentials.Records.Single();
        var first = Path.Combine(directory, "active.kdbx");
        var fallback = Path.Combine(directory, "previous.kdbx");
        var third = Path.Combine(directory, "after-interruption.kdbx");
        using var key = KdbxKey.Create("Synthetic envelope checks");
        using var doc = KdbxDocument.Create("Envelope test", Quick);
        var snapshot = new Snapshot(KdbxFile.Save(doc, key));
        Vault.WriteNewFile(first, snapshot, envelope);
        Vault.WriteNewFile(fallback, snapshot, envelope, EnvelopePurpose.Previous, "previous");
        var initial = File.ReadAllBytes(first);
        var previous = File.ReadAllBytes(fallback);
        Require(initial.AsSpan(0, 4).SequenceEqual("SVE!"u8) && !initial.AsSpan(40, 12).SequenceEqual(previous.AsSpan(40, 12)),
            "active and previous files receive different nonces and contain an outer envelope");
        Require(envelope.Read(first, EnvelopePurpose.Active, "active").Hash == snapshot.Hash, "exact underlying bytes recovered");
        Refuse(() => envelope.Read(first, EnvelopePurpose.Previous, "previous"), "vault_envelope_invalid");
        Refuse(() => envelope.Read(first, EnvelopePurpose.Active, "substitution"), "vault_envelope_invalid");
        Refuse(() => LocalVaultEnvelope.Open(directory, Guid.NewGuid(), credentials), "vault_envelope_key_unavailable");
        var substituted = initial.ToArray();

        foreach (var offset in new[] { 4, 5, 7, 24, 45, 57, 88, substituted.Length - 1 })
        {
            initial.CopyTo(substituted, 0);
            substituted[offset] ^= 1;
            using var input = new MemoryStream(substituted);
            Refuse(() => envelope.Read(input, EnvelopePurpose.Active, "active"), "vault_envelope_invalid");
        }
        credentials.Records[record.Key] = RandomNumberGenerator.GetBytes(32);
        Refuse(() => envelope.Read(first, EnvelopePurpose.Active, "active"), "vault_envelope_invalid");
        credentials.Records.Remove(record.Key);
        Refuse(() => envelope.Read(first, EnvelopePurpose.Active, "active"), "vault_envelope_key_unavailable");
        Require(initial.SequenceEqual(File.ReadAllBytes(first)), "key loss preserves protected local data");
        credentials.Records.Add(record.Key, record.Value);

        try
        {
            using var interrupted = new MemoryStream(new byte[1], writable: false);
            envelope.Write(interrupted, snapshot, EnvelopePurpose.Active, "active");
            throw new InvalidOperationException("Interrupted protected write did not fail.");
        }
        catch (NotSupportedException) { }
        envelope = LocalVaultEnvelope.Open(directory, profile, credentials);
        Vault.WriteNewFile(third, snapshot, envelope);
        var after = File.ReadAllBytes(third);
        Require(System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(after.AsSpan(44, 8)) == 3,
            "interruption consumes a nonce across restart");
        Require(initial.SequenceEqual(File.ReadAllBytes(first)), "interruption preserves installed vault");
        using (var lockFile = new FileStream(Path.Combine(directory, "envelope-nonce.lock"), FileMode.Open, FileAccess.Write, FileShare.None))
        using (var rejected = new MemoryStream())
            Refuse(() => envelope.Write(rejected, snapshot, EnvelopePurpose.Active, "active"), "vault_envelope_in_use");

        var ledger = Path.Combine(directory, "envelope-nonce.json");
        var committed = File.ReadAllText(ledger);
        File.WriteAllText(ledger, committed.Replace("\"Next\":4", "\"Next\":1", StringComparison.Ordinal));
        using (var rejected = new MemoryStream())
            Refuse(() => envelope.Write(rejected, snapshot, EnvelopePurpose.Active, "active"), "vault_envelope_nonce_unavailable");
        File.WriteAllText(ledger, committed);

        foreach (var size in new[] { 64 * 1024, 1024 * 1024, 8 * 1024 * 1024 })
        {
            var data = RandomNumberGenerator.GetBytes(size);
            snapshot.Bytes.AsSpan(0, 12).CopyTo(data);
            var sample = new Snapshot(data);
            using var output = new MemoryStream(size + 104);
            var measure = Stopwatch.StartNew();
            envelope.Write(output, sample, EnvelopePurpose.Baseline, "benchmark");
            var write = measure.Elapsed.TotalMilliseconds;
            measure.Restart();
            output.Position = 0;
            var inner = envelope.Read(output, EnvelopePurpose.Baseline, "benchmark");
            Require(inner.Hash == sample.Hash, "benchmark verifies the decrypted hash");
            Console.WriteLine($"Managed envelope {size / 1024} KiB: reserve and encrypt {write:F2} ms, verify and decrypt {measure.Elapsed.TotalMilliseconds:F2} ms.");
        }
        Console.WriteLine("RFC 8439, managed envelope, key loss, substitution, tampering and durable nonce reservation passed.");

        static void Refuse(Action action, string code)
        {
            try { action(); }
            catch (PilotFailure failure) when (failure.Code == code) { return; }
            throw new InvalidOperationException("Expected protected storage refusal " + code);
        }
    }

    private static void CheckRfc8439()
    {
        var key = Convert.FromHexString("808182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9F");
        var nonce = Convert.FromHexString("070000004041424344454647");
        var associated = Convert.FromHexString("50515253C0C1C2C3C4C5C6C7");
        var plaintext = Convert.FromHexString(
            "4C616469657320616E642047656E746C656D656E206F662074686520636C617373206F66202739393A204966204920636F756C64206F6666657220796F75206F6E6C79206F6E652074697020666F7220746865206675747572652C2073756E73637265656E20776F756C642062652069742E");
        var expected = Convert.FromHexString(
            "D31A8D34648E60DB7B86AFBC53EF7EC2A4ADED51296E08FEA9E2B5A736EE62D63DBEA45E8CA9671282FAFB69DA92728B1A71DE0A9E060B2905D6A5B67ECD3B3692DDBD7F2D778B8C9803AEE328091B58FAB324E4FAD675945585808B4831D7BC3FF4DEF08E4B7A9DE576D26586CEC64B6116");
        Span<byte> tag = stackalloc byte[16];
        var encrypted = new byte[plaintext.Length];
        using var algorithm = new ChaCha20Poly1305(key);
        algorithm.Encrypt(nonce, plaintext, encrypted, tag, associated);
        Require(encrypted.SequenceEqual(expected) && tag.SequenceEqual(Convert.FromHexString("1AE10B594F09E26A7E902ECBD0600691")),
            "RFC 8439 section 2.8.2");
    }
}
