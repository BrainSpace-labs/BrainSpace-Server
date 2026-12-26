package server

import (
	"bytes"
	"fmt"
	"html/template"
	"path"
	"strings"
)

// assets/icons holds the lucide icons the pages use, lucide being the app's icon set: the files of lucide-static as
// they are, with their license. The template function icon puts one into a page as inline SVG.

var icons = func() map[string]template.HTML {
	files, err := assetFiles.ReadDir("assets/icons")
	if err != nil {
		panic(err)
	}
	out := map[string]template.HTML{}
	for _, file := range files {
		data, err := assetFiles.ReadFile("assets/icons/" + file.Name())
		if err != nil {
			panic(err)
		}
		out[strings.TrimSuffix(file.Name(), path.Ext(file.Name()))] = inlineIcon(file.Name(), data)
	}
	return out
}()

// inlineIcon keeps the shapes of a lucide file. The width and height are attributes, so a component's stylesheet
// sizes the icons in it. Every icon stands next to its text or in a labelled control, so screen readers skip it.
func inlineIcon(name string, svg []byte) template.HTML {
	_, rest, opened := bytes.Cut(svg, []byte("<svg"))
	_, rest, tagged := bytes.Cut(rest, []byte(">"))
	shapes, _, closed := bytes.Cut(rest, []byte("</svg>"))
	if !opened || !tagged || !closed {
		panic("assets/icons/" + name + " is no icon")
	}
	return template.HTML(`<svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">` +
		strings.Join(strings.Fields(string(shapes)), " ") + `</svg>`)
}

func icon(name string) (template.HTML, error) {
	svg, ok := icons[name]
	if !ok {
		return "", fmt.Errorf("there is no icon %q in assets/icons", name)
	}
	return svg, nil
}
