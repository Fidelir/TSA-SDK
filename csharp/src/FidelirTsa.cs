namespace Fidelir.Tsa;

/// <summary>
/// Fidelir Public TSA SDK for .NET: an RFC 3161 client (<see cref="StampAsync"/>) and a strict 7-check verifier
/// (<see cref="VerifyAsync"/>).
/// <para>
/// The SDK is stateless and operates entirely in memory: it never reads or writes files, never prints, and never consults
/// environment variables. All network I/O goes through a pluggable <see cref="Transport"/>, and certificate-embedded
/// URLs are subject to a strict network policy (https only, public addresses only) unless relaxed with
/// <see cref="VerifyOptions.AllowHttp"/> / <see cref="VerifyOptions.AllowPrivateNetwork"/>.
/// </para>
/// Exit codes in results: 0 = valid/stamped, 1 = usage/I/O/network error, 2 = cryptographic/policy/revocation failure.
/// The normative behavior is defined in docs/sdk-contract.md.
/// </summary>
public static partial class FidelirTsa
{
}
