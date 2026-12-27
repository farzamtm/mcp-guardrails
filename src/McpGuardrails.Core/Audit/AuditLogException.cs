namespace McpGuardrails.Core.Audit;

/// <summary>A record could not be written to the audit log.</summary>
public sealed class AuditLogException(string message, Exception? innerException = null)
    : Exception(message, innerException);
