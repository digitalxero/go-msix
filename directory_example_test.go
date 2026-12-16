package msix_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"image"
	"image/png"
	"strings"

	msix "go.digitalxero.dev/go-msix"
)

func ExampleNewBuilderWithDirectoryMarkers() {
	var logo, pkg bytes.Buffer
	if err := png.Encode(&logo, image.NewRGBA(image.Rect(0, 0, 50, 50))); err != nil {
		panic(err)
	}

	dirs := []string{"Data", "Data/Empty", "Data/Defaults"}
	err := msix.NewBuilderWithDirectoryMarkers(dirs...).
		WithIdentity(msix.NewIdentity().WithName("Example.Data").
			WithVersion("1.0.0.0").WithPublisher("CN=Example").WithProcessorArchitecture("x64").Build()).
		WithProperties(msix.NewProperties().WithFramework(true).WithAllowExecution(false).
			WithDisplayName("Example Data").WithPublisherDisplayName("Example").WithLogo("logo.png").Build()).
		WithDependencies(msix.NewDependencies().
			AddTargetDeviceFamily("Windows.Desktop", "10.0.17763.0", "10.0.22621.0").Build()).
		AddResource(msix.NewResource().WithLanguage("en-us").Build()).
		AddFileFromBytes("logo.png", logo.Bytes()).
		AddFileFromBytes("Data/Defaults/settings.json", []byte(`{}`)).
		Build(context.Background(), &pkg)
	if err != nil {
		panic(err)
	}

	z, err := zip.NewReader(bytes.NewReader(pkg.Bytes()), int64(pkg.Len()))
	if err != nil {
		panic(err)
	}
	for _, f := range z.File {
		if strings.HasPrefix(f.Name, "Data/") {
			fmt.Println(f.Name, f.UncompressedSize64)
		}
	}
	// Output:
	// Data/Defaults/settings.json 2
	// Data/Empty/MSIXPackagingToolGeneratedFile.txt 0
}
