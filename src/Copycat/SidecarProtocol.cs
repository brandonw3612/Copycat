using System.Text.Json;
using System.Text.Json.Serialization;

namespace Copycat;

internal sealed class SidecarEvent
{
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("host")]
    public string? Host { get; set; }

    [JsonPropertyName("port")]
    public int Port { get; set; }

    [JsonPropertyName("certPath")]
    public string? CertPath { get; set; }

    [JsonPropertyName("certTrusted")]
    public bool? CertTrusted { get; set; }

    [JsonPropertyName("alreadyTrusted")]
    public bool? AlreadyTrusted { get; set; }

    [JsonPropertyName("systemProxy")]
    public bool? SystemProxy { get; set; }

    [JsonPropertyName("data")]
    public JsonElement? Data { get; set; }

    [JsonPropertyName("code")]
    public string? Code { get; set; }

    [JsonPropertyName("message")]
    public string? Message { get; set; }

    [JsonPropertyName("reason")]
    public string? Reason { get; set; }
}

internal sealed class SidecarCommand
{
    [JsonPropertyName("id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Id { get; set; }

    [JsonPropertyName("cmd")]
    public required string Cmd { get; set; }
}

internal sealed class TrustCaOutput
{
    [JsonPropertyName("certPath")]
    public string? CertPath { get; set; }

    [JsonPropertyName("trusted")]
    public bool Trusted { get; set; }

    [JsonPropertyName("alreadyTrusted")]
    public bool? AlreadyTrusted { get; set; }
}

internal sealed class RestoreProxyOutput
{
    [JsonPropertyName("backupPath")]
    public string? BackupPath { get; set; }

    [JsonPropertyName("restored")]
    public bool Restored { get; set; }
}

[JsonSerializable(typeof(SidecarEvent))]
[JsonSerializable(typeof(SidecarCommand))]
[JsonSerializable(typeof(TrustCaOutput))]
[JsonSerializable(typeof(RestoreProxyOutput))]
internal partial class SidecarJsonContext : JsonSerializerContext
{
}
