package msix_test

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msix "go.digitalxero.dev/go-msix"
)

const markerName = "MSIXPackagingToolGeneratedFile.txt"

func directoryFixture(b msix.Builder) msix.Builder {
	return b.WithIdentity(auditIdentity().Build()).
		WithProperties(auditProperties().WithFramework(true).WithAllowExecution(false).Build()).
		WithDependencies(msix.NewDependencies().
			AddTargetDeviceFamily("Windows.Desktop", "10.0.17763.0", "10.0.26100.0").Build()).
		AddResource(msix.NewResource().WithLanguage("en-us").Build()).
		AddFileFromBytes("logo.png", []byte("logo"))
}

func TestDirectoryMarkers(t *testing.T) {
	build := func(paths ...string) []byte {
		t.Helper()
		b := directoryFixture(msix.NewBuilderWithDirectoryMarkers(paths...)).
			AddFileFromBytes("Populated/deep/item.bin", []byte("payload")).
			AddFileFromBytes("Own/"+strings.ToLower(markerName), []byte("mine"))
		data, err := auditBuild(b)
		require.NoError(t, err)
		return data
	}

	data := build("Data", "/Data/Empty/", `data\empty`, "Data/Empty", "Data/Other",
		"populated", "POPULATED/deep", "own", "Pop")
	assert.Equal(t, data, build("Pop", "own", "POPULATED/deep", "populated",
		"Data/Other", `data\empty`, "Data/Empty", "Data"))
	files := unzip(t, data)
	assert.Equal(t, "payload", string(files["Populated/deep/item.bin"]))
	assert.Equal(t, "mine", string(files["Own/"+strings.ToLower(markerName)]))
	for _, dir := range []string{"Data/Empty", "Data/Other", "Pop"} {
		require.Contains(t, files, dir+"/"+markerName)
		assert.Empty(t, files[dir+"/"+markerName])
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Len(t, z.File, 9, "three payloads, three markers, three footprints")
	for _, f := range z.File {
		assert.False(t, f.FileInfo().IsDir(), f.Name)
	}
}

func TestDirectoryMarkersNoOpAndBuilderReuse(t *testing.T) {
	base := func(b msix.Builder) []byte {
		t.Helper()
		data, err := auditBuild(directoryFixture(b).
			AddFileFromBytes("Data/Nested/"+markerName, nil))
		require.NoError(t, err)
		return data
	}
	want := base(msix.NewBuilder())
	assert.Equal(t, want, base(msix.NewBuilderWithDirectoryMarkers()))
	assert.Equal(t, want, base(msix.NewBuilderWithDirectoryMarkers("data", "data/NESTED")))

	paths := []string{"Data/Nested"}
	b := directoryFixture(msix.NewBuilderWithDirectoryMarkers(paths...))
	paths[0] = "Changed"
	first, err := auditBuild(b)
	require.NoError(t, err)
	require.Contains(t, unzip(t, first), "Data/Nested/"+markerName)
	again, err := auditBuild(b)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	b.AddFileFromBytes("Data/Nested/"+markerName, nil)
	after, err := auditBuild(b)
	require.NoError(t, err)
	assert.Equal(t, want, after, "a real payload replaces the need for a marker on the next build")
}

func TestDirectoryMarkerValidation(t *testing.T) {
	for _, dir := range []string{
		"", "/", `\`, ".", "a/..", "a/./b", "a//b", "a//", `\\host\share`, "C:/Data",
		"a/NUL.txt", "a.", "a ", "a:b", "x\x00y", "\xff", strings.Repeat("a", 256),
		"AppxManifest.xml", "appxblockmap.XML/child", "AppxSignature.p7x",
		"APPXSTREAMMAP.XML", "[content_types].xml", "AppxMetadata", "AppxMetadata/CodeIntegrity.cat",
		"Microsoft.System.Package.Metadata", "MICROSOFT.SYSTEM.PACKAGE.METADATA/data",
		"LOGO.PNG", `logo.PNG\child`, "a/file", "A/File/subdir",
	} {
		t.Run(dir, func(t *testing.T) {
			b := directoryFixture(msix.NewBuilderWithDirectoryMarkers(dir)).
				AddFileSource("A/FILE", func() (io.ReadCloser, error) {
					t.Fatal("invalid directory must fail before reading payloads")
					return nil, nil
				})
			data, err := auditBuild(b)
			require.Error(t, err)
			assert.Empty(t, data)
		})
	}
}

func TestDirectoryMarkerEscapedCollisions(t *testing.T) {
	// An authored escape is literal input. The marker must not reuse an
	// existing ZIP name or turn a file into a parent, even across case aliases.
	for _, name := range []string{
		"some%20dir",
		"Some%20Dir/" + strings.ToLower(markerName),
		"Some%20Dir/" + markerName + "/file.bin",
	} {
		t.Run(name, func(t *testing.T) {
			data, err := auditBuild(directoryFixture(msix.NewBuilderWithDirectoryMarkers("Some Dir")).
				AddFileFromBytes(name, []byte("keep")))
			require.ErrorContains(t, err, "conflicts")
			assert.Empty(t, data)
		})
	}
}

func TestDirectoryMarkerCannotSupplyManifestPayload(t *testing.T) {
	b := directoryFixture(msix.NewBuilderWithDirectoryMarkers("Data")).
		WithProperties(auditProperties().Build()).
		AddApplication(msix.NewApplication().WithID("Web").WithStartPage("Data/" + markerName).
			WithVisualElements(auditVisual()).Build())
	data, err := auditBuild(b)
	require.ErrorContains(t, err, "references missing payload")
	assert.Empty(t, data)
}

func TestDirectoryMarkerPathLimits(t *testing.T) {
	// Each segment is legal, but the complete generated path must fit both
	// the block map's UTF-16 name and the ZIP local header after escaping.
	for _, dir := range []string{
		strings.Repeat(strings.Repeat("a", 255)+"/", 128),
		strings.Repeat(strings.Repeat("日", 255)+"/", 29),
	} {
		data, err := auditBuild(directoryFixture(msix.NewBuilderWithDirectoryMarkers(dir)))
		require.ErrorContains(t, err, "too long")
		assert.Empty(t, data)
	}
}

func TestDirectoryMarkerMetadata(t *testing.T) {
	const dir = "Data/Café + 100%"
	const part = "Data/Caf%C3%A9%20%2B%20100%25/" + markerName
	data, err := auditBuild(directoryFixture(msix.NewBuilderWithDirectoryMarkers(dir)))
	require.NoError(t, err)
	files := unzip(t, data)
	require.Contains(t, files, part)
	assert.Empty(t, files[part])
	var blockMap struct {
		Files []struct {
			Name    string   `xml:"Name,attr"`
			Size    string   `xml:"Size,attr"`
			LfhSize int      `xml:"LfhSize,attr"`
			Blocks  []string `xml:"Block"`
		} `xml:"File"`
	}
	require.NoError(t, xml.Unmarshal(files["AppxBlockMap.xml"], &blockMap))
	require.Len(t, blockMap.Files, 3)
	marker := blockMap.Files[0]
	assert.Equal(t, `Data\Café + 100%\`+markerName, marker.Name)
	assert.Equal(t, "0", marker.Size)
	assert.Equal(t, 30+len(part), marker.LfhSize)
	assert.Empty(t, marker.Blocks, "Microsoft's SDK writes zero blocks for a zero-byte file")
	var types struct {
		Defaults []struct {
			Extension string `xml:"Extension,attr"`
			MIME      string `xml:"ContentType,attr"`
		} `xml:"Default"`
	}
	require.NoError(t, xml.Unmarshal(files["[Content_Types].xml"], &types))
	var textTypes []string
	for _, d := range types.Defaults {
		if d.Extension == "txt" {
			textTypes = append(textTypes, d.MIME)
		}
	}
	assert.Equal(t, []string{"text/plain"}, textTypes)
}
