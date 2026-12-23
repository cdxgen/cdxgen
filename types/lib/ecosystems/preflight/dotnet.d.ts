/**
 * Pre-flight of `dotnet`, `nuget` and `msbuild` restores.
 *
 * NuGet asks every enabled source about every package, unless
 * `packageSourceMapping` routes the name. Restore is safe when each source an
 * internal name could be asked of is trusted or local. The configuration is
 * the one NuGet reads for the directory of the project or solution: the
 * machine's, the user's, then every nuget.config from the filesystem root
 * down, where `<clear />` drops what came before.
 *
 * Commands that restore nothing still evaluate the project, and MSBuild then
 * downloads the SDKs it names by version. An internal SDK is held to the same
 * sources.
 *
 * `--ignore-failed-sources` is removed, so that a trusted feed that fails is
 * an error rather than a smaller list of sources.
 */
export {};
//# sourceMappingURL=dotnet.d.ts.map