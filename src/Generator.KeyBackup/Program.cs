using System.Security.Cryptography;
using System.Text;

try
{
    if (args is ["self-test"])
    {
        SelfTest();
        return 0;
    }
    if (args.Length != 2 || args[0] is not ("create-demo" or "check-demo"))
        throw new InvalidOperationException("Usage: create-demo <new private backup folder> | check-demo <backup folder>");
    Console.WriteLine("DEMO ONLY. Never use production keys with the public repository.");
    string folder = Path.GetFullPath(args[1]);
    if (Console.IsInputRedirected)
        throw new InvalidOperationException("Interactive terminal required; do not supply passwords through arguments or redirected input.");
    char[] password = ReadPassword("Backup passphrase: ");
    try
    {
        if (args[0] == "create-demo")
        {
            if (password.Length < 16)
                throw new InvalidOperationException("Use a strong unique passphrase of at least 16 characters.");
            char[] confirm = ReadPassword("Confirm passphrase: ");
            try
            {
                if (!password.AsSpan().SequenceEqual(confirm)) throw new InvalidOperationException("Passphrases do not match.");
            }
            finally { Array.Clear(confirm); }
            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Backup.Create(folder, signer, password);
        }
        using var restored = Backup.Restore(folder, password);
        Console.WriteLine("Verified demo public-key SHA-256: " + Backup.Fingerprint(restored));
        Console.WriteLine("Encrypted backup verified. Keep two independent private copies and store the passphrase separately.");
    }
    finally { Array.Clear(password); }
    return 0;
}
catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
{
    // Never log a passphrase, PEM content, or unexpected exception data.
    Console.Error.WriteLine("Operation rejected. Check folder, passphrase, backup integrity and public-key pin. No secret was uploaded.");
    return 1;
}

static char[] ReadPassword(string prompt)
{
    Console.Write(prompt);
    var buffer = new char[1024];
    int count = 0;
    try
    {
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (count > 0) buffer[--count] = '\0'; continue; }
            if (!char.IsControl(key.KeyChar))
            {
                if (count == buffer.Length) throw new InvalidOperationException("Passphrase too long.");
                buffer[count++] = key.KeyChar;
            }
        }
        Console.WriteLine();
        return buffer.AsSpan(0, count).ToArray();
    }
    finally { Array.Clear(buffer); }
}

static void SelfTest()
{
    string root = Path.Combine(Path.GetTempPath(), "DemoKeyBackup-" + Guid.NewGuid().ToString("N"));
    char[] password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToCharArray();
    char[] wrong = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToCharArray();
    byte[] message = Encoding.UTF8.GetBytes("synthetic licence payload");
    try
    {
        byte[] signature, originalPublic;
        using (var original = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            originalPublic = original.ExportSubjectPublicKeyInfo();
            signature = original.SignData(message, HashAlgorithmName.SHA256);
            Backup.Create(root, original, password);
            ExpectFailure(() => Backup.Create(root, original, password));
        }
        ExpectFailure(() => { using var invalid = Backup.Restore(root, wrong); });
        using var restored = Backup.Restore(root, password);
        if (!originalPublic.SequenceEqual(restored.ExportSubjectPublicKeyInfo()) ||
            !restored.VerifyData(message, signature, HashAlgorithmName.SHA256))
            throw new InvalidOperationException("Recovery changed the signing identity.");
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(originalPublic, out _);
        if (!verifier.VerifyData(message, restored.SignData(message, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256))
            throw new InvalidOperationException("Recovered signer failed.");
        string publicPath = Path.Combine(root, Backup.PublicName);
        string publicPem = File.ReadAllText(publicPath);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(publicPath, other.ExportSubjectPublicKeyInfoPem());
        ExpectFailure(() => { using var invalid = Backup.Restore(root, password); });
        File.WriteAllText(publicPath, publicPem);
        string encryptedPath = Path.Combine(root, Backup.PrivateName);
        string encrypted = File.ReadAllText(encryptedPath);
        if (!encrypted.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            throw new InvalidOperationException("Expected encrypted PKCS#8.");
        File.WriteAllText(encryptedPath, "corrupt backup");
        ExpectFailure(() => { using var invalid = Backup.Restore(root, password); });
        File.WriteAllText(encryptedPath, encrypted);
        using var final = Backup.Restore(root, password);
        if (Backup.Fingerprint(final) != Backup.Fingerprint(restored)) throw new InvalidOperationException("Fingerprint mismatch.");
        Console.WriteLine("PASS: encrypted backup, overwrite denial, wrong passphrase, same public key, old signature verification, restored signing, mismatched pin, corrupted backup.");
    }
    finally
    {
        Array.Clear(password);
        Array.Clear(wrong);
        if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
    }
}

static void ExpectFailure(Action action)
{
    try { action(); }
    catch (Exception ex) when (ex is CryptographicException or ArgumentException or IOException or InvalidOperationException) { return; }
    throw new Exception("Invalid recovery operation was accepted.");
}

static class Backup
{
    public const string PrivateName = "demo-private.encrypted.pem";
    public const string PublicName = "demo-public.pem";
    public static void Create(string folder, ECDsa signer, ReadOnlySpan<char> password)
    {
        if (Directory.Exists(folder) || File.Exists(folder)) throw new IOException("Backup directory already exists.");
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(folder);
        else Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        // Only encrypted private-key data is written. Use a private directory outside any checkout.
        WriteNew(Path.Combine(folder, PrivateName), signer.ExportEncryptedPkcs8PrivateKeyPem(password,
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600000)));
        WriteNew(Path.Combine(folder, PublicName), signer.ExportSubjectPublicKeyInfoPem());
    }

    private static void WriteNew(string path, string text)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var file = new FileStream(path, options);
        using var writer = new StreamWriter(file);
        writer.Write(text);
        writer.Flush();
        file.Flush(flushToDisk: true);
    }

    public static ECDsa Restore(string folder, ReadOnlySpan<char> password)
    {
        string encrypted = File.ReadAllText(Path.Combine(folder, PrivateName));
        if (!encrypted.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            throw new CryptographicException("Encrypted PKCS#8 required.");
        var key = ECDsa.Create();
        try
        {
            key.ImportFromEncryptedPem(encrypted, password);
            using var pin = ECDsa.Create();
            pin.ImportFromPem(File.ReadAllText(Path.Combine(folder, PublicName)));
            if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value ||
                !key.ExportSubjectPublicKeyInfo().SequenceEqual(pin.ExportSubjectPublicKeyInfo()))
                throw new CryptographicException("Public-key pin mismatch.");
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    public static string Fingerprint(ECDsa key) => Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
}
