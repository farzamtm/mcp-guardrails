using System.Text.Json.Serialization;

namespace McpGuardrails.Core.Intent;

/// <summary>What the intent gate does with its verdict.</summary>
/// <remarks>
/// Serialized as a string, like <see cref="Policy.Verdict"/>, so the policy
/// reads as prose and a new member cannot change the meaning of an old file.
/// </remarks>
[JsonConverter(typeof(JsonStringEnumConverter<IntentMode>))]
public enum IntentMode
{
    /// <summary>The gate does not exist: no context loaded, no judge, no audit field.</summary>
    [JsonStringEnumMemberName("off")]
    Off,

    /// <summary>Ask the judge and record the answer; never change the decision.</summary>
    [JsonStringEnumMemberName("shadow")]
    Shadow,

    /// <summary>Send anything that is not a match to the approval gate.</summary>
    [JsonStringEnumMemberName("enforce")]
    Enforce,
}
