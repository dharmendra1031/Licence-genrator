using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Dharmu.Security.Core.Licensing;
using Dharmu.Security.Core.Machine;
using Dharmu.Security.LicenseTool;

const string product = "BusinessLite-DEMO";
const string keyId = "persistent-demo-only";
if (args.Length != 5) throw new ArgumentException("Expected: operation register-directory identifier days expected-revision");
string operation = args[0];
if (operation is not ("issue" or "renew" or "revoke" or "replace" or "report"))
    throw new ArgumentException("Unknown operation.");
string root = Path.GetFullPath(args[1]);
long id = Number(args[2]);
long days = Number(args[3]);
long revision = Number(args[4]);
if (operation == "issue" && (id < 1 || id > 1000000 || revision != 0)) throw new ArgumentException("Synthetic customer ID must be 1-1000000 and expected revision 0.");
if (operation is "issue" or "renew" && (days < 1 || days > 3650)) throw new ArgumentException("Validity must be 1-3650 days.");
if (operation is "renew" or "revoke" or "replace" && (id <= 0 || revision <= 0)) throw new ArgumentException("Supply licence ID and current revision.");

string key = Environment.GetEnvironmentVariable("DEMO_ISSUER_PRIVATE_KEY") ?? throw new InvalidOperationException("Configure a dedicated DEMO_ISSUER_PRIVATE_KEY secret. Never use the production key.");
using var signer = ECDsa.Create();
signer.ImportFromPem(key);
if (signer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
    throw new InvalidOperationException("Expected P-256 demo key.");
string publicKey = signer.ExportSubjectPublicKeyInfoPem();
string pin = Path.Combine(root, "demo-public-key.pem");
string ledger = Path.Combine(root, "ledger");
Directory.CreateDirectory(root);
using var transaction = new FileStream(Path.Combine(root, ".register.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
if (File.Exists(pin))
{
    if (File.ReadAllText(pin) != publicKey) throw new InvalidOperationException("Demo signing key mismatch.");
}
else if (Directory.Exists(ledger) && Directory.EnumerateFiles(ledger, "*.lic").Any())
    throw new InvalidOperationException("Existing ledger has no public key pin.");

var issuer = new LicenseIssuer(ledger, signer, keyId, new Dictionary<string,string> { [keyId] = publicKey });
var records = issuer.List();
if (records.Any(x => x.ProductCode != product || x.ProductId != 1 || x.IsLifetime))
    throw new InvalidOperationException("Only synthetic demo records are permitted.");
var now = DateTime.UtcNow;
string? output = null;
if (operation == "issue")
{
    if (records.Any(x => x.CustomerId == id)) throw new InvalidOperationException("Customer already exists; use renew or replace.");
    using var device = new DemoDevice();
    output = issuer.Issue(new ActivationRequestGenerator(device).Generate(product, now), product, id, 1, (int)days, now);
}
else if (operation != "report")
{
    var current = records.Single(x => x.LicenseId == id);
    if (current.Revision != revision) throw new InvalidOperationException("Stale revision. Open the latest register before retrying.");
    if (operation == "renew") output = issuer.Renew(id, (int)days, now);
    else if (operation == "revoke") output = issuer.Revoke(id, now);
    else
    {
        using var device = new DemoDevice();
        output = issuer.Replace(id, new ActivationRequestGenerator(device).Generate(product, now), now);
    }
}
if (!File.Exists(pin)) File.WriteAllText(pin, publicKey);
records = issuer.List();
var rows = records.Select(x => new
{
    customerId = x.CustomerId,
    customer = "Demo Customer " + x.CustomerId,
    licenseId = x.LicenseId.ToString(CultureInfo.InvariantCulture),
    revision = x.Revision,
    machineCode = x.MachineCode,
    issuedAtUtc = x.IssuedAtUtc,
    expiresAtUtc = x.ExpiresAtUtc,
    status = x.IsRevoked ? "Revoked" : x.ExpiresAtUtc <= now ? "Expired" : x.ExpiresAtUtc <= now.AddDays(30) ? "Due soon" : "Active"
}).ToArray();
File.WriteAllText(Path.Combine(root, "register.json"), JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }));
var report = new List<string> { "# Synthetic licence register", "", "DEMO ONLY. All times UTC. Never use real customer data.", "", "Status as of " + now.ToString("u"), "", "| Customer | Licence ID | Revision | Expiry (UTC) | Status |", "|---|---|---:|---|---|" };
foreach (var row in rows)
    report.Add($"| {row.customer} | {row.licenseId} | {row.revision} | {row.expiresAtUtc:u} | {row.status} |");
File.WriteAllLines(Path.Combine(root, "REGISTER.md"), report);
Directory.CreateDirectory("register-output");
File.Copy(Path.Combine(root, "register.json"), "register-output/register.json", true);
File.Copy(Path.Combine(root, "REGISTER.md"), "register-output/REGISTER.md", true);
if (output != null) File.Copy(output, "register-output/selected-demo.lic", true);
Console.WriteLine($"PASS {operation}; synthetic records={records.Count}");

static long Number(string input) => long.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : throw new ArgumentException("Use nonnegative decimal numbers.");
sealed class DemoDevice : IMachineIdentityProvider, IDisposable
{
    private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public byte[] ExportPublicKey() => key.ExportSubjectPublicKeyInfo();
    public string GetMachineCode() => Convert.ToHexString(SHA256.HashData(ExportPublicKey()));
    public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256);
    public void Dispose() => key.Dispose();
}
