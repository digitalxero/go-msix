# go-msix

A pure Go library for creating MSIX packages programmatically, with optional code signing support.

## Features

- Build MSIX packages entirely in Go — no external tools or Windows SDK required
- **Streaming**: payload files are never fully loaded into memory. Building a multi-GB
  package uses only a few MB of heap (signed or unsigned).
- Fluent, type-safe builder API — every component is an interface with a builder
- Code sign packages using PFX/P12 certificates or an explicit certificate + key
- AppxManifest.xml support for UAP, desktop, COM, restricted-capability and
  package-level extensions
- Correct 64KB block compression and AppxBlockMap generation per Microsoft spec
- Deterministic, reproducible output

## Install

```
go get go.digitalxero.dev/go-msix
```

## Usage

### Build an unsigned package

```go
package main

import (
	"context"
	"os"

	"go.digitalxero.dev/go-msix"
)

func main() {
	f, err := os.Create("MyApp.msix")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	err = msix.NewBuilder().
		WithIdentity(msix.NewIdentity().
			WithName("MyCompany.MyApp").
			WithVersion("1.0.0.0").
			WithPublisher("CN=MyCompany").
			WithProcessorArchitecture("x64").
			Build()).
		WithProperties(msix.NewProperties().
			WithDisplayName("My App").
			WithPublisherDisplayName("My Company").
			WithLogo(`Assets\StoreLogo.png`).
			Build()).
		WithDependencies(msix.NewDependencies().
			AddTargetDeviceFamily("Windows.Desktop", "10.0.17763.0", "10.0.22621.0").
			Build()).
		WithCapabilities(msix.NewCapabilities().
			AddRestricted("runFullTrust").
			Build()).
		AddResource(msix.NewResource().WithLanguage("en-us").Build()).
		AddApplication(msix.NewApplication().
			WithID("App").
			WithExecutable("MyApp.exe").
			WithEntryPoint("Windows.FullTrustApplication").
			WithVisualElements(msix.NewVisualElements().
				WithDisplayName("My App").
				WithDescription("My desktop application").
				WithBackgroundColor("#464646").
				WithSquare150x150Logo(`Assets\Square150x150Logo.png`).
				WithSquare44x44Logo(`Assets\Square44x44Logo.png`).
				Build()).
			Build()).
		AddFile(`Assets\StoreLogo.png`, "/path/to/StoreLogo.png").
		AddFile(`Assets\Square150x150Logo.png`, "/path/to/Square150x150Logo.png").
		AddFile(`Assets\Square44x44Logo.png`, "/path/to/Square44x44Logo.png").
		AddFile("MyApp.exe", "/path/to/MyApp.exe").
		Build(context.Background(), f)
	if err != nil {
		panic(err)
	}
}
```

Configuration and payload-source errors are deferred and returned from `Build`.
The builder rejects colliding/reserved Windows payload names, invalid core
manifest values, missing referenced executables/images and duplicate application
or extension registrations. Qualified image variants are supported; applications
without an executable remain available for documented activation-only modes.
See [audit validation](docs/audit-validation.md) for the individual checks and
native validation boundaries.

### Build a signed package

```go
err := msix.NewBuilder().
	// ... identity, properties, dependencies, application as above ...
	WithSigning(msix.NewSigning().WithPFX("certificate.pfx", "password").Build()).
	Build(context.Background(), f)
```

Or supply the certificate and key directly:

```go
cert, key, chain, err := msix.LoadPFX("certificate.pfx", "password")
if err != nil {
	panic(err)
}

signing := msix.NewSigning().
	WithCertificate(cert).
	WithPrivateKey(key).
	WithCertChain(chain...).
	Build()

err = msix.NewBuilder().
	// ... manifest configuration ...
	WithSigning(signing).
	Build(context.Background(), f)
```

The private key must match the certificate, and Identity.Publisher must exactly
match Windows' rendering of the certificate subject, including RDN ordering and
quoting. RFC 2253 (`pkix.Name.String()`) uses a different format. A successful Build
performs authoring checks; Windows trust and deployment are separate checks.

### Adding files (streaming)

All payloads are streamed; their contents are never fully held in memory. Each
Build snapshots the source's first read, then uses those same bytes for the block
map, signing and ZIP output. One-shot reader spills are removed when Build returns.

```go
// From disk — opened lazily and streamed during Build
b.AddFile(`Assets\logo.png`, "/path/to/logo.png")

// From bytes (kept in memory — for small, already-loaded data)
b.AddFileFromBytes("config.json", jsonData)

// From a one-shot reader — streamed to a temp file so it can be re-read during Build
b.AddFileFromReader("data.bin", reader)

// From a custom re-openable source — streamed, never buffered
b.AddFileSource("big.dat", func() (io.ReadCloser, error) {
	return os.Open("/path/to/big.dat")
})
```

### Preserve directory paths with visible markers

Use `NewBuilderWithDirectoryMarkers` in place of `NewBuilder` only when a
directory must exist in the installed package even if it has no payload files.
Pass package paths, then configure the manifest and add files as usual.

```go
dirs := []string{"Data", "Data/Empty", "Data/Defaults"}
b := msix.NewBuilderWithDirectoryMarkers(dirs...)
b.AddFileFromBytes("Data/Defaults/settings.json", []byte(`{}`))
// Configure identity, properties, dependencies and applications as above.
err := b.Build(ctx, output)
```

Here `Build` adds just `Data/Empty/MSIXPackagingToolGeneratedFile.txt`.
It is a **visible, zero-byte file** following the
[MSIX Packaging Tool convention](https://www.tmurgent.com/TmBlog/?p=3117).
Windows [packages payload files](https://learn.microsoft.com/en-us/windows/win32/api/appxpackaging/nf-appxpackaging-iappxpackagewriter-addpayloadfile)
and their paths. The resulting directory contains the marker and has the usual
[package write restrictions](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes#installation).

- Existing files and deeper directories already provide their parents. A caller's
  file with the marker name keeps its contents and spelling.
- Both slash styles and one trailing separator are accepted. Duplicate requests
  share one path, using the lexicographically first spelling after normalization.
- `Build` reports invalid paths, reserved names and conflicts with files before
  writing the package. `NewBuilder()` never adds markers.

### Application extensions

Extensions are added with their own builders:

```go
app := msix.NewApplication().
	WithID("App").
	WithExecutable("MyApp.exe").
	AddExtension(msix.NewProtocol().WithName("myapp-scheme").Build()).
	AddExtension(msix.NewFileTypeAssociation().
		WithName("myfiles").
		AddSupportedFileType(msix.NewFileType().WithExtension(".myf").Build()).
		Build()).
	Build()
```

## Requirements

- Go 1.23 or later

## License

See [LICENSE](LICENSE) for details.
