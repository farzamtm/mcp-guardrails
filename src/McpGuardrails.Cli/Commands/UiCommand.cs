using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using McpGuardrails.Core.LocalUi;
using McpGuardrails.Core.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace McpGuardrails.Cli.Commands;

/// <summary>
/// <c>ui</c>: serves the local dashboard - the audit log, today's budget, what
/// the scanners found and an inbox for approvals - on a loopback port until it
/// is stopped.
/// </summary>
/// <remarks>
/// <para>A separate process from the proxy, started by the person, not by the
/// MCP client. It finds the proxies' files by the same environment variables and
/// defaults they use, and proxies find it through the rendezvous file this
/// command writes (see <see cref="UiRendezvous"/>) and removes when it stops.</para>
///
/// <para>Bound to 127.0.0.1 only, on a port the operating system picks unless
/// <c>--port</c> says otherwise; there is no flag to listen elsewhere, because a
/// page that answers security questions has no business on a network. The
/// logic is <see cref="DashboardApp"/>, under unit tests; this class only binds
/// the port, moves bytes in and out and manages the rendezvous file, and the
/// smoke test drives it end to end.</para>
/// </remarks>
internal sealed class UiCommand : ICliCommand
{
    public async Task<int> RunAsync(string[] args)
    {
        var port = ParsePort(CliArgs.Value(args, "--port"));
        var policyPath = CliArgs.Value(args, "--policy") ?? CliPaths.ConfigPath("GUARDRAILS_POLICY", "policy.yaml");

        PolicyDocument policy;
        try
        {
            policy = PolicyLoader.LoadFromFileOrEmpty(policyPath);
        }
        catch (PolicyException ex)
        {
            throw new CommandFailedException(1, ex.Message);
        }

        var secret = RandomNumberGenerator.GetBytes(32);
        var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));

        var dashboard = new DashboardApp(new DashboardOptions(
            CliPaths.ConfigPath("GUARDRAILS_AUDIT", "audit.jsonl"),
            CliPaths.ConfigPath("GUARDRAILS_BUDGET_DB", "budgets.db"),
            policy.EffectiveBudgets.Daily,
            secret,
            token,
            CliPaths.BudgetStorageSetting()));

        // An empty builder reads no configuration at all. An explicit Listen
        // beats ASPNETCORE_URLS but is *added to* any Kestrel:Endpoints from the
        // environment or an appsettings.json in the working directory, which
        // could put this page on the network.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, port);
            kestrel.Limits.MaxRequestBodySize = 256 * 1024;
            kestrel.AddServerHeader = false;
        });
        builder.Logging.ClearProviders();
        CliLogging.ToStandardError(builder.Logging, listing: true);

        await using var app = builder.Build();
        app.Run(context => Serve(dashboard, context, app.Lifetime.ApplicationStopping));

        try
        {
            await app.StartAsync();
        }
        catch (IOException ex)
        {
            // Almost always "address already in use" for an explicit --port.
            throw new CommandFailedException(1, $"Could not listen on 127.0.0.1:{port}: {ex.Message}");
        }

        var address = new Uri(app.Urls.First());
        var endpoint = new UiEndpoint(new Uri($"http://127.0.0.1:{address.Port}/"), secret);
        var rendezvousPath = CliPaths.ConfigPath(UiRendezvous.FileVariable, UiRendezvous.FileName);
        var rendezvous = UiRendezvous.Serialize(endpoint, Environment.ProcessId, DateTimeOffset.UtcNow);
        try
        {
            UiRendezvousFile.Write(rendezvousPath, rendezvous);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CommandFailedException(1, $"Could not write {rendezvousPath}: {ex.Message}");
        }

        try
        {
            // stdout, not the log: it is this command's output, and the one
            // line a person needs. The token is in the fragment so the browser
            // never sends it anywhere.
            Console.Out.WriteLine($"Dashboard: {endpoint.Url}#token={token}");
            Console.Out.WriteLine("Open that address in a browser. Stop with Ctrl+C; proxies find this dashboard through " + rendezvousPath);
            await Console.Out.FlushAsync();

            await app.WaitForShutdownAsync();
        }
        finally
        {
            UiRendezvousFile.RemoveIfOurs(rendezvousPath, rendezvous);
        }

        return 0;
    }

    private static int ParsePort(string? value)
    {
        if (value is null)
        {
            return 0;
        }

        return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 0 and <= 65535
            ? port
            : throw new CommandFailedException(2, "--port must be a number from 0 to 65535 (0 lets the system choose).");
    }

    private static async Task Serve(DashboardApp dashboard, HttpContext context, CancellationToken stopping)
    {
        var request = context.Request;

        using var body = new MemoryStream();
        await request.Body.CopyToAsync(body, context.RequestAborted);

        // A graceful shutdown waits for requests in flight without cancelling
        // them, and a question waiting for a person is one. Withdraw it at once.
        using var withdrawn = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, stopping);

        var response = await dashboard.HandleAsync(
            new DashboardRequest(
                request.Method,
                request.Path.Value ?? "",
                request.Host.HasValue ? request.Host.Value : null,
                context.Connection.LocalPort,
                Header(request, DashboardApp.TokenHeader),
                Header(request, "X-Guardrails-Signature"),
                body.ToArray(),
                Header(request, "X-Guardrails-Nonce")),
            withdrawn.Token);

        context.Response.StatusCode = response.Status;
        context.Response.ContentType = response.ContentType;
        foreach (var (name, value) in response.Headers)
        {
            context.Response.Headers[name] = value;
        }

        // Kestrel refuses even an empty write on a 204.
        if (response.Body.Length > 0)
        {
            await context.Response.Body.WriteAsync(response.Body, context.RequestAborted);
        }
    }

    private static string? Header(HttpRequest request, string name) =>
        request.Headers[name].ToString() is { Length: > 0 } value ? value : null;
}
