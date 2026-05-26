using System.Text.Json.Nodes;

namespace Copycat;

public class HeadersCapturedEventArgs(JsonObject headers) : EventArgs
{
    public JsonObject Headers { get; } = headers;
}