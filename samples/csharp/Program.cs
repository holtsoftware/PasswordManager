// Creates a vault in a temporary folder and uses it from C#, through the C API.
// Run with the folder of libpmcore in LD_LIBRARY_PATH (on Windows, in PATH).
using System.Runtime.InteropServices;
using System.Text;

unsafe
{
    var root = Directory.CreateTempSubdirectory("pm-sample-").FullName;
    try
    {
        Directory.CreateDirectory(Path.Combine(root, "synced"));
        using var folder = new Utf8(Path.Combine(root, "synced"));
        using var data = new Utf8(Path.Combine(root, "data"));
        using var cache = new Utf8(Path.Combine(root, "cache"));
        using var name = new Utf8("Sample");
        using var login = new Utf8("login");
        using var title = new Utf8("GitHub");
        using var kind = new Utf8("password");
        using var query = new Utf8("gihtub");

        Check(Pm.pm_storage_open_folder(folder.Str, out var storage));
        var config = new PmConfig { StructSize = (uint)sizeof(PmConfig), DataDir = data.Str, CacheDir = cache.Str };
        var password = Secret("correct horse battery staple"u8);
        Check(Pm.pm_vault_create(&config, storage, name.Str, password, out var key, out var vault));

        var options = new PmPasswordOptions { StructSize = (uint)sizeof(PmPasswordOptions), Length = 20, Lower = 1, Upper = 1, Digits = 1, Symbols = 1 };
        Check(Pm.pm_generate_password(&options, out var generated));
        Check(Pm.pm_entry_new(vault, login.Str, out var entry));
        Check(Pm.pm_entry_set_title(entry, title.Str));
        Check(Pm.pm_entry_add_field(entry, kind.Str, 1, generated, out var field));
        Check(Pm.pm_entry_save(entry));
        Check(Pm.pm_vault_sync(vault, out var changes));

        Check(Pm.pm_vault_search(vault, query.Str, 10, out var list));
        Check(Pm.pm_list_get(list, 0, out var found));
        Check(Pm.pm_entry_get_field(entry, &field, out var value));
        var same = Pm.pm_secret_data(value).Span.SequenceEqual(Pm.pm_secret_data(generated).Span);
        Console.WriteLine($"Found \"{found.Title}\" by searching with a typo. Password read back correctly: {same}");

        Pm.pm_secret_free(value);
        Pm.pm_list_free(list);
        Pm.pm_changes_free(changes);
        Pm.pm_entry_free(entry);
        Pm.pm_secret_free(generated);
        Pm.pm_vault_close(vault);
        Pm.pm_secret_free(key);
        Pm.pm_secret_free(password);
        Pm.pm_storage_free(storage);
        return same ? 0 : 1;
    }
    finally
    {
        Directory.Delete(root, true);
    }
}

static unsafe nint Secret(ReadOnlySpan<byte> bytes)
{
    fixed (byte* p = bytes)
    {
        Check(Pm.pm_secret_create(new PmStr { Data = p, Length = (nuint)bytes.Length }, out var secret));
        return secret;
    }
}

static void Check(int status)
{
    if (status != 0)
        throw new InvalidOperationException(Marshal.PtrToStringUTF8(Pm.pm_status_message(status)));
}

// Text in unmanaged memory, for passing to the library. Not for secrets.
sealed unsafe class Utf8(string text) : IDisposable
{
    readonly nint memory = Marshal.StringToCoTaskMemUTF8(text);
    public PmStr Str => new() { Data = (byte*)memory, Length = (nuint)Encoding.UTF8.GetByteCount(text) };
    public void Dispose() => Marshal.FreeCoTaskMem(memory);
}

unsafe struct PmStr // also pm_bytes
{
    public byte* Data;
    public nuint Length;
    public readonly ReadOnlySpan<byte> Span => new(Data, checked((int)Length));
    public override readonly string ToString() => Encoding.UTF8.GetString(Span);
}
unsafe struct PmId { public fixed byte Bytes[16]; }
struct PmConfig { public uint StructSize; public PmStr DataDir, CacheDir; }
struct PmSummary { public PmId Id; public PmStr Type, Title, Username, Url; public long ModifiedMs; }
struct PmPasswordOptions { public uint StructSize, Length; public byte Lower, Upper, Digits, Symbols, AvoidAmbiguous; }

static unsafe partial class Pm
{
    const string Lib = "pmcore";
    [LibraryImport(Lib)] public static partial nint pm_status_message(int status);
    [LibraryImport(Lib)] public static partial int pm_secret_create(PmStr data, out nint secret);
    [LibraryImport(Lib)] public static partial PmStr pm_secret_data(nint secret);
    [LibraryImport(Lib)] public static partial void pm_secret_free(nint secret);
    [LibraryImport(Lib)] public static partial int pm_storage_open_folder(PmStr path, out nint storage);
    [LibraryImport(Lib)] public static partial void pm_storage_free(nint storage);
    [LibraryImport(Lib)] public static partial int pm_vault_create(PmConfig* config, nint storage, PmStr name, nint password, out nint secretKey, out nint vault);
    [LibraryImport(Lib)] public static partial void pm_vault_close(nint vault);
    [LibraryImport(Lib)] public static partial int pm_vault_sync(nint vault, out nint changes);
    [LibraryImport(Lib)] public static partial void pm_changes_free(nint changes);
    [LibraryImport(Lib)] public static partial int pm_vault_search(nint vault, PmStr query, nuint max, out nint list);
    [LibraryImport(Lib)] public static partial int pm_list_get(nint list, nuint index, out PmSummary summary);
    [LibraryImport(Lib)] public static partial void pm_list_free(nint list);
    [LibraryImport(Lib)] public static partial int pm_entry_new(nint vault, PmStr type, out nint entry);
    [LibraryImport(Lib)] public static partial int pm_entry_set_title(nint entry, PmStr title);
    [LibraryImport(Lib)] public static partial int pm_entry_add_field(nint entry, PmStr kind, byte isSecret, nint value, out PmId id);
    [LibraryImport(Lib)] public static partial int pm_entry_get_field(nint entry, PmId* field, out nint value);
    [LibraryImport(Lib)] public static partial int pm_entry_save(nint entry);
    [LibraryImport(Lib)] public static partial void pm_entry_free(nint entry);
    [LibraryImport(Lib)] public static partial int pm_generate_password(PmPasswordOptions* options, out nint password);
}
