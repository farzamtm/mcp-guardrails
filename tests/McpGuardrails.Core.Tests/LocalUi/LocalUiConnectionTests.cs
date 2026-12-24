using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.LocalUi;
using McpGuardrails.Core.Scanners;

namespace McpGuardrails.Core.Tests.LocalUi;

/// <summary>The production transport against a port that answers the challenge.</summary>
public sealed partial class LocalUiConnectionTests
{
    private static readonly byte[] _secret = "0123456789abcdef"u8.ToArray();

    [GeneratedRegex("X-Guardrails-Nonce: ([0-9a-f]+)")]
    private static partial Regex Nonce();

    /// <summary>Reads one request's headers, and as much of its body as came with them.</summary>
    private static async Task<string> ReadRequest(NetworkStream stream)
    {
        var text = new StringBuilder();
        var buffer = new byte[4096];
        while (!text.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
        {
            var read = await stream.ReadAsync(buffer);
            if (read == 0)
            {
                break;
            }

            text.Append(Encoding.UTF8.GetString(buffer, 0, read));
        }

        return text.ToString();
    }

    private static async Task AnswerChallenge(NetworkStream stream, string connection)
    {
        var nonce = Nonce().Match(await ReadRequest(stream)).Groups[1].Value;
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" +
            $"X-Guardrails-Signature: {UiSignature.Hello(_secret, nonce)}\r\nConnection: {connection}\r\n\r\n"));
    }

    private static LocalUiApprovalChannel Channel(TcpListener listener)
    {
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var endpoint = new UiEndpoint(new Uri($"http://127.0.0.1:{port}/"), _secret);
        return new(() => endpoint, SecretScannerSettings.Default, LocalUiApprovalChannel.CreateHandler);
    }

    private static ApprovalRequest Request() =>
        new("fs__delete_file", "approve-deletes", "Delete a file?") { Mode = ApprovalMode.LocalUi, CallHash = "sha256:abc" };

    [Fact]
    public async Task TheQuestion_FollowsTheChallengeOnTheSameConnection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var asked = Channel(listener).RequestAsync(Request(), CancellationToken.None).AsTask();

        using var client = await listener.AcceptTcpClientAsync();
        var stream = client.GetStream();
        await AnswerChallenge(stream, "keep-alive");

        Assert.StartsWith("POST /api/approvals ", await ReadRequest(stream), StringComparison.Ordinal);
        client.Close();
        Assert.Equal(ApprovalOutcome.Failed, await asked);
    }

    [Fact]
    public async Task AfterTheProvenConnectionIsGone_TheQuestionIsNotSentOnAnother()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var asked = Channel(listener).RequestAsync(Request(), CancellationToken.None).AsTask();

        using (var client = await listener.AcceptTcpClientAsync())
        {
            await AnswerChallenge(client.GetStream(), "close");
        }

        Assert.Equal(ApprovalOutcome.Failed, await asked);
        Assert.False(listener.Pending(), "nothing may connect to the port a second time");
    }

    [Fact]
    public async Task APortNobodyListensOn_IsUnavailable()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var channel = Channel(listener);
        listener.Stop();

        Assert.Equal(ApprovalOutcome.Unavailable, await channel.RequestAsync(Request(), CancellationToken.None));
    }
}
