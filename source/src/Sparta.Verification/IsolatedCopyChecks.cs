using System.Security.Cryptography;
using Sparta.Core;
using Sparta.Kdbx;

/// <summary>Checks run against an isolated copy of a vault archive (--isolated-copy), never the original.</summary>
internal static class IsolatedCopyChecks
{
    internal static int Verify(string copy, string keyFile)
    {
        Console.WriteLine("Enter the disposable fixture password. Input is hidden.");
        var password = new char[1024];
        var length = 0;
        byte[]? keys = null;
        try
        {
            while (true)
            {
                var character = Console.ReadKey(intercept: true);
                if (character.Key == ConsoleKey.Enter) break;
                if (character.Key == ConsoleKey.Backspace && length > 0)
                    password[--length] = '\0';
                else if (!char.IsControl(character.KeyChar) && length < password.Length)
                    password[length++] = character.KeyChar;
            }
            keys = File.ReadAllBytes(keyFile);
            using var credentials = KdbxKey.Create(password.AsSpan(0, length), keyFile: keys);
            var text = File.ReadAllBytes(copy);
            using var source = KdbxFile.Open(text, credentials);
            var count = source.Entries().Count;
            if (!source.CanWrite)
            {
                Console.WriteLine($"Authenticated fixture with {count} entries. Its extra metadata is read-only.");
                return 2;
            }
            var encrypted = KdbxFile.Save(source, credentials);
            using var reopened = KdbxFile.Open(encrypted, credentials);
            if (!Reconciler.Equivalent(source, reopened) || count != reopened.Entries().Count)
                return 1;
            Console.WriteLine($"PASS: isolated Strongbox fixture, {count} entries, KDBX {source.FormatVersion:X8}, {source.Settings.Cipher}/{source.Settings.Derivation}.");
            return 0;
        }
        catch (KdbxCompatibilityException error)
        {
            Console.WriteLine("Fixture compatibility: " + error.Message);
            return 2;
        }
        catch (Exception error)
        {
            Console.WriteLine($"Fixture verification failed ({error.GetType().Name}).");
            return 1;
        }
        finally
        {
            Array.Clear(password);
            if (keys is not null) CryptographicOperations.ZeroMemory(keys);
        }
    }
}
