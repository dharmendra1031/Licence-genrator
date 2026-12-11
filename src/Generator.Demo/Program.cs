using System.Security.Cryptography;
using System.Text.Json;
using Dharmu.Security.Core.Licensing;
using Dharmu.Security.Core.Machine;
using Dharmu.Security.LicenseTool;

if (args.Length != 1 || !int.TryParse(args[0], out int days) || days < 1 || days > 3650)
    throw new ArgumentException("Supply synthetic validity days (1-3650).");

const string product = "BusinessLite-DEMO";
const string keyId = "disposable-demo";
var now = DateTime.UtcNow;
string folder = Path.Combine(Path.GetTempPath(), "LicenceGenerator-" + Guid.NewGuid().ToString("N"));
using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var first = new DemoDevice();
using var second = new DemoDevice();
var trusted = new Dictionary<string, string> { [keyId] = signer.ExportSubjectPublicKeyInfoPem() };
var validator = new EcdsaLicenseValidator();

try
{
    var issuer = new LicenseIssuer(folder, signer, keyId, trusted);
    var request = new ActivationRequestGenerator(first).Generate(product, now);
    string path = issuer.Issue(request, product, 1, 1, days, now);
    long id = issuer.List().Single().LicenseId;
    string initial = File.ReadAllText(path);
    Check(validator.Validate(initial, trusted, product, first.GetMachineCode(), now).IsValid, "issue");
    Check(validator.Validate(initial, trusted, product, second.GetMachineCode(), now).Status == LicenseValidationStatus.MachineMismatch, "wrong device rejected");
    Check(validator.Validate(initial, trusted, "BusinessLite", first.GetMachineCode(), now).Status == LicenseValidationStatus.ProductMismatch, "production product rejected");
    string renewed = File.ReadAllText(issuer.Renew(id, days, now.AddSeconds(1)));
    var result = validator.Validate(renewed, trusted, product, first.GetMachineCode(), now.AddSeconds(1));
    Check(result.IsValid && result.License!.Revision == 2 && result.License.ExpiresAtUtc == now.AddDays(days * 2), "renew");
    string revoked = File.ReadAllText(issuer.Revoke(id, now.AddSeconds(2)));
    Check(validator.Validate(revoked, trusted, product, first.GetMachineCode(), now.AddSeconds(2)).Status == LicenseValidationStatus.Revoked, "revoke");
    var replacementTime = now.AddSeconds(3);
    string replacementRequest = new ActivationRequestGenerator(second).Generate(product, replacementTime);
    string replacement = File.ReadAllText(issuer.Replace(id, replacementRequest, replacementTime));
    var replaced = validator.Validate(replacement, trusted, product, second.GetMachineCode(), replacementTime);
    Check(replaced.IsValid && replaced.License!.ReplacesLicenseId == id && replaced.License.ExpiresAtUtc == now.AddDays(days * 2), "replace");
    Check(issuer.History(id).Select(x => x.Revision).SequenceEqual(new long[] { 1, 2, 3 }), "revision history");
    Check(new LicenseIssuer(folder, signer, keyId, trusted).List().Count == 2, "reopen ledger");
    Directory.CreateDirectory("demo-output");
    File.WriteAllText("demo-output/issued.lic", initial);
    File.WriteAllText("demo-output/renewed.lic", renewed);
    File.WriteAllText("demo-output/revoked.lic", revoked);
    File.WriteAllText("demo-output/replacement.lic", replacement);
    File.WriteAllText("demo-output/demo-public-key.pem", trusted[keyId]);
    File.WriteAllText("demo-output/register.json", JsonSerializer.Serialize(issuer.List(), new JsonSerializerOptions { WriteIndented = true }));
    File.WriteAllText("demo-output/README.txt", "SYNTHETIC DEMO ONLY. Disposable public key, test product and simulated devices. Cannot activate production BusinessLite. Private key never exported.");
}
finally
{
    if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
}

static void Check(bool ok, string step)
{
    if (!ok) throw new InvalidOperationException("FAIL: " + step);
    Console.WriteLine("PASS: " + step);
}

sealed class DemoDevice : IMachineIdentityProvider, IDisposable
{
    private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public byte[] ExportPublicKey() => key.ExportSubjectPublicKeyInfo();
    public string GetMachineCode() => Convert.ToHexString(SHA256.HashData(ExportPublicKey()));
    public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256);
    public void Dispose() => key.Dispose();
}
