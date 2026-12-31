using System.Security.Cryptography;
using System.Xml.Linq;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Sparta.Kdbx;

if (args is ["--isolated-copy", var archive, var keyPath])
    return IsolatedCopyChecks.Verify(archive, keyPath);
if (args is ["--rich-oracle", var directory, "generate" or "verify"])
{
    CoreChecks.RichOracle(directory, verifyPeer: args[2] == "verify");
    return 0;
}
if (args is ["--template-oracle", var templateFile, "generate" or "verify"])
{
    CoreChecks.TemplateOracle(templateFile, args[2] == "verify");
    return 0;
}
if (args is ["--r3-batch-child", var batchDirectory, var batchEntryId, var batchCheckpoint])
{
    CoreChecks.RunR3BatchChild(batchDirectory, Guid.Parse(batchEntryId), batchCheckpoint);
    return 1;
}
if (args is ["--history-095-peer", var historyVault, "generate" or "maintain"])
{
    CoreChecks.History095Peer(historyVault, generate: args[2] == "generate");
    return 0;
}
if (args is ["--r3-peer-reconcile", var peerDirectory])
{
    await CoreChecks.CheckIndependentR3Peers(peerDirectory);
    return 0;
}
if (args is ["--095-corrections"])
{
    await CoreChecks.Check095Correction();
    return 0;
}
if (args is ["--notes-100"])
{
    await CoreChecks.Check100NotesNewlines();
    return 0;
}
if (args is ["--import-100"])
{
    await CoreChecks.Import100();
    return 0;
}
if (args is ["--pilot-110"])
{
    await CoreChecks.Pilot110();
    await CoreChecks.Maintenance112();
    await CoreChecks.Maintenance114();
    await CoreChecks.Maintenance115();
    await CoreChecks.Maintenance118();
    await CoreChecks.Storage110();
    await CoreChecks.Hello110();
    await CoreChecks.Recovery110();
    await CoreChecks.Import100();
    return 0;
}
if (args is ["--interop-118", "create", var interopFolder])
{
    await CoreChecks.Interop118Create(interopFolder);
    return 0;
}
if (args is ["--interop-118", "totp", var interopVault, var interopTitle])
{
    await CoreChecks.Interop118Totp(interopVault, interopTitle);
    return 0;
}
if (args is ["--interop-118", "tags", var interopOriginal, var interopSaved])
{
    CoreChecks.Interop118Tags(interopOriginal, interopSaved);
    return 0;
}
if (args is ["--interop-118", "verify", var interopCheck])
{
    await CoreChecks.Interop118Verify(interopCheck);
    return 0;
}
if (args is ["--interop-119", "export", var interopExport])
{
    await CoreChecks.Interop119Export(interopExport);
    return 0;
}
if (args is ["--interop-119", "compare", var interopCompare])
{
    CoreChecks.Interop119Compare(interopCompare);
    return 0;
}
if (args is ["--interop-119", "import", var interopImport])
{
    await CoreChecks.Interop119Import(interopImport);
    return 0;
}
if (args is ["--maintenance-118"])
{
    await CoreChecks.Maintenance118();
    return 0;
}
if (args is ["--opening-120"])
{
    await CoreChecks.Opening120();
    return 0;
}
if (args is ["--maintenance-119"])
{
    CoreChecks.Maintenance119();
    await CoreChecks.GroupCopy119();
    return 0;
}
if (args is ["--password-100"])
{
    CoreChecks.Check095MasterPasswordEstimate();
    return 0;
}
if (args is ["--ownership-100"])
{
    CoreChecks.Check100CheckOwnership();
    return 0;
}
if (args is ["--provenance-100", .. var provenance])
    return await CoreChecks.Provenance100(provenance);
if (args is ["--wire"])
{
    await WireChecks.CheckFirstReadback();
    Console.WriteLine("PASS loopback HTTP: original probe sequence, byte corruption, exact weak If-Match and concurrent connections.");
    return 0;
}

var checks = 0;
var timer = System.Diagnostics.Stopwatch.StartNew();
CheckHex(SHA256.HashData("abc"u8), "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", "SHA-256");
CheckHex(HMACSHA256.HashData(Enumerable.Repeat((byte)0x0b, 20).ToArray(), "Hi There"u8),
    "B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7", "RFC 4231 HMAC");
using (var aes = Aes.Create())
{
    aes.Key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    CheckHex(aes.EncryptEcb(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"), PaddingMode.None),
        "8EA2B7CA516745BFEAFC49904B496089", "FIPS 197 AES-256");
}
CheckHex(KdbxCryptography.Apply(KdbxCryptography.CreateStream(3, new byte[32], new byte[12]), new byte[16]),
    "76B8E0ADA0F13D90405D6AE55386BD28", "RFC 8439 ChaCha20");
CheckHex(KdbxCryptography.Apply(KdbxCryptography.CreateStream(2, new byte[32], new byte[8]), new byte[16]),
    "9A97F65B9B4C721B960A672145FCA8D4", "eSTREAM Salsa20");
Argon(Argon2Parameters.Argon2d, "512B391B6F1162975371D30919734294F868E3BE3984F3C1A13A4DB9FABE4ACB");
Argon(Argon2Parameters.Argon2id, "0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659");

var syntheticKeyFile = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
using var key = KdbxKey.Create("Sparta synthetic only", keyFile: syntheticKeyFile);
using var wrongKey = KdbxKey.Create("Wrong synthetic key");
using var wrongFile = KdbxKey.Create("Sparta synthetic only", keyFile: new byte[32]);
foreach (var cipher in Enum.GetValues<KdbxCipher>())
foreach (var kdf in Enum.GetValues<KdbxDerivation>())
foreach (var zipped in new[] { true, false })
{
    var settings = kdf == KdbxDerivation.Aes ? new(cipher, kdf, zipped, 12) :
        new KdbxSettings(cipher, kdf, zipped, 2, 32 * 1024, 2, 0x13);
    using var d = KdbxDocument.Create("Synthetic verification", settings);
    var entryId = Guid.NewGuid();
    var entry = new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(entryId)), KdbxDocument.Times(DateTimeOffset.UtcNow));
    d.RootGroup.Add(entry);
    KdbxDocument.SetField(entry, "Password", "Foxtrot   ", true);
    KdbxDocument.SetField(entry, "Notes", "    ", false);
    entry.Add(new XElement("Binary", new XElement("Key", "fixture"), new XElement("Value", new XAttribute("Ref", "0"))));
    d.Binaries.Add([1, 42, 43]);
    var encoded = KdbxFile.Save(d, key);
    using var roundtrip = KdbxFile.Open(encoded, key);
    Check(roundtrip.Settings == settings && roundtrip.Identity == d.Identity && roundtrip.CanWrite, "cipher/KDF settings");
    Check(KdbxDocument.Field(roundtrip.FindEntry(entryId)!, "Password") == "Foxtrot   " &&
        KdbxDocument.Field(roundtrip.FindEntry(entryId)!, "Notes") == "    " &&
        roundtrip.Binaries.Single().SequenceEqual(new byte[] { 1, 42, 43 }), "protected fields, whitespace, attachment");
    Check(!encoded.SequenceEqual(KdbxFile.Save(d, key)), "fresh encryption material");
    Reject<KdbxAuthenticationException>(() => KdbxFile.Open(encoded, wrongKey), "incorrect password");
    Reject<KdbxAuthenticationException>(() => KdbxFile.Open(encoded, wrongFile), "incorrect key file");
    var corrupted = encoded.ToArray();
    corrupted[^10] ^= 1;
    Reject<InvalidDataException>(() => KdbxFile.Open(corrupted, key), "corrupted payload");
}
using (var capability = KdbxDocument.Create("Malformed test", new KdbxSettings(KdbxCipher.Aes256, KdbxDerivation.Aes, false, 8)))
{
    var initial = KdbxFile.Save(capability, key);
    var cancelled = new CancellationToken(canceled: true);
    Reject<OperationCanceledException>(() => KdbxFile.Open(initial, key, cancelled), "cancelled open");
    Reject<OperationCanceledException>(() => KdbxFile.Save(capability, key, cancelled), "cancelled save");
    foreach (var length in new[] { 0, 8, 12, 21, initial.Length - 1 })
        Reject<InvalidDataException>(() => KdbxFile.Open(initial[..length], key), "truncated vault");
    initial[14] ^= 1;
    Reject<InvalidDataException>(() => KdbxFile.Open(initial, key), "corrupted header");
    capability.RootGroup.Add(new XElement("Entry", new XElement("UUID", KdbxDocument.Pack(capability.Identity))));
    Reject<InvalidDataException>(() => KdbxFile.Save(capability, key), "duplicate UUID");
}
using (var excessive = KdbxDocument.Create("Bounds", new(KdbxCipher.Aes256, KdbxDerivation.Argon2id, false, 2, 1024UL * 1024 * 1024, 2, 0x13)))
    Reject<KdbxCompatibilityException>(() => KdbxFile.Save(excessive, key), "excessive Argon2 memory");

if (args.Length >= 2 && args[0] == "--external")
{
    using var oracleKey = KdbxKey.Create("Sparta interoperability synthetic");
    using var reference = KdbxFile.Open(File.ReadAllBytes(args[1]), oracleKey);
    Check(reference.Entries().Count > 0 && reference.CanWrite, "external oracle KDBX opens safely");
    var first = reference.RootGroup.Descendants("Entry").First(e => e.Parent?.Name == "Group");
    if (args.Length == 3)
    {
        KdbxDocument.SetField(first, "Title", "Sparta changed title", false);
        KdbxDocument.SetField(first, "Password", "Sparta changed synthetic password", true);
        using var newFile = new FileStream(args[2], FileMode.CreateNew);
        newFile.Write(KdbxFile.Save(reference, oracleKey));
    }
    Console.WriteLine($"External KDBX {reference.FormatVersion:X8} {reference.Settings.Cipher}/{reference.Settings.Derivation}: {reference.Entries().Count} entries.");
}
await CoreChecks.Run();
// Last: it installs the process-wide creation observer (a no-op outside this check).
CoreChecks.Check100CheckOwnership();
Console.WriteLine($"PASS {checks} assertions in {timer.ElapsedMilliseconds} ms.");

void Check(bool result, string label)
{
    if (!result) throw new InvalidOperationException("Check failed: " + label);
    checks++;
}

void CheckHex(byte[] actual, string expected, string label) =>
    Check(Convert.ToHexString(actual) == expected, label);

void Reject<T>(Action operation, string label) where T : Exception
{
    try { operation(); }
    catch (T) { checks++; return; }
    throw new InvalidOperationException("Expected rejection: " + label);
}

void Argon(int type, string expected)
{
    var parameters = new Argon2Parameters.Builder(type).WithVersion(0x13)
        .WithIterations(3).WithMemoryAsKB(32).WithParallelism(4)
        .WithSalt(Enumerable.Repeat((byte)2, 16).ToArray()).WithSecret(Enumerable.Repeat((byte)3, 8).ToArray())
        .WithAdditional(Enumerable.Repeat((byte)4, 12).ToArray()).Build();
    var generator = new Argon2BytesGenerator();
    generator.Init(parameters);
    var result = new byte[32];
    generator.GenerateBytes(Enumerable.Repeat((byte)1, 32).ToArray(), result);
    CheckHex(result, expected, "RFC 9106 Argon2");
}

return 0;
