using System.Security.Cryptography;

#if SPARTA_IMPORT
namespace Sparta.Import;
#else
namespace Sparta.Kdbx;
#endif

/// <summary>
/// A size-limited memory stream for decrypted data that leaves no copy of it behind (1.1.9). An ordinary
/// <see cref="MemoryStream"/> grows by copying into a larger array and abandoning the old one, and a derived stream's
/// span writes pass through a shared pooled array; neither is cleared. Here a replaced array is overwritten as soon as its
/// contents have moved, span writes go straight into the stream's own array, and disposing overwrites the last array.
/// </summary>
/// <remarks>
/// <see cref="MemoryStream.ToArray"/> returns a copy the caller owns and must clear. Compiled into Sparta.Import as well,
/// which has no reference to this project.
/// </remarks>
/// <param name="limit">The most bytes the stream may hold; one more is refused before it is stored.</param>
/// <param name="exceeded">Makes the exception for a write over the limit.</param>
internal sealed class ClearingMemoryStream(int limit, Func<Exception> exceeded) : MemoryStream
{
    /// <summary>Every growth of a memory stream is an assignment here, so this is the one place an array is replaced.</summary>
    public override int Capacity
    {
        get => base.Capacity;
        set
        {
            var previous = GetBuffer();
            base.Capacity = value;
            if (!ReferenceEquals(previous, GetBuffer())) CryptographicOperations.ZeroMemory(previous);
        }
    }

    public override void Write(ReadOnlySpan<byte> source)
    {
        Require(source.Length);
        var start = (int)Position;
        if (start + source.Length > Length) SetLength(start + source.Length);
        source.CopyTo(GetBuffer().AsSpan(start));
        Position = start + source.Length;
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void WriteByte(byte value)
    {
        Require(1);
        base.WriteByte(value);
    }

    public override void SetLength(long value)
    {
        if (value > limit) throw exceeded();
        base.SetLength(value);
    }

    // Written as a subtraction so that no sum can wrap past the limit (CWE-190).
    private void Require(int count)
    {
        if (count > limit - Position) throw exceeded();
    }

    protected override void Dispose(bool disposing)
    {
        // The array stays reachable through GetBuffer after disposal, and clearing it twice is harmless.
        if (disposing) CryptographicOperations.ZeroMemory(GetBuffer());
        base.Dispose(disposing);
    }
}
