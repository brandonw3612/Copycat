using System.Text.Json.Nodes;

namespace Copycat;

/// <summary>
/// Event arguments carrying the captured and purified credentials/headers JSON object.
/// </summary>
/// <param name="headers">The captured JSON payload containing <c>EApiHeaders</c>, <c>Cookies</c>, and <c>Headers</c>.</param>
public class HeadersCapturedEventArgs(JsonObject headers) : EventArgs
{
    /// <summary>
    /// Gets the captured JSON object.
    /// </summary>
    public JsonObject Headers { get; } = headers;
}
