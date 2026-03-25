package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"sherlock/internal/pipeline"
)

type errBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errResp struct {
	Ok    bool    `json:"ok"`
	Error errBody `json:"error"`
}

func jsonErr(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errResp{Ok: false, Error: errBody{Code: code, Message: message}})
}

// analyzeHandler handles POST /api/analyze.
// It accepts a multipart form with fields "blk", "rev", and "xor", writes
// them to OS temp files, runs the analysis pipeline, and returns the
// AnalysisReport JSON. Temp files are always removed after the request.
func analyzeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "use POST")
		return
	}

	// Guard against unbounded uploads (~256 MB).
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
	if err := r.ParseMultipartForm(256 << 20); err != nil {
		jsonErr(w, http.StatusBadRequest, "INVALID_UPLOAD", fmt.Sprintf("could not parse multipart form: %v", err))
		return
	}

	type tmpFile struct {
		path string
	}
	var temps []tmpFile

	cleanup := func() {
		for _, t := range temps {
			os.Remove(t.path)
		}
	}
	defer cleanup()

	saveField := func(field string) (string, error) {
		fhs := r.MultipartForm.File[field]
		if len(fhs) == 0 {
			return "", fmt.Errorf("missing file field: %s", field)
		}
		fh := fhs[0]
		src, err := fh.Open()
		if err != nil {
			return "", fmt.Errorf("open %s: %w", field, err)
		}
		defer src.Close()

		tmp, err := os.CreateTemp("", "sherlock-"+field+"-*")
		if err != nil {
			return "", fmt.Errorf("create temp for %s: %w", field, err)
		}
		tmpPath := tmp.Name()
		temps = append(temps, tmpFile{path: tmpPath})

		if _, err := io.Copy(tmp, src); err != nil {
			tmp.Close()
			return "", fmt.Errorf("write temp for %s: %w", field, err)
		}
		tmp.Close()
		return tmpPath, nil
	}

	blkPath, err := saveField("blk")
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "MISSING_FILE", err.Error())
		return
	}
	revPath, err := saveField("rev")
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "MISSING_FILE", err.Error())
		return
	}
	xorPath, err := saveField("xor")
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "MISSING_FILE", err.Error())
		return
	}

	rep, _, err := pipeline.AnalyzeBlockFiles(blkPath, revPath, xorPath)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "ANALYSIS_FAILED", err.Error())
		return
	}

	// Use the uploaded blk filename if available, else the temp path basename.
	if fhs := r.MultipartForm.File["blk"]; len(fhs) > 0 {
		rep.File = filepath.Base(fhs[0].Filename)
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"ok":true}`)
	})

	mux.HandleFunc("/api/analyze", analyzeHandler)

	// Serve pre-built analysis files for fallback/debugging.
	mux.Handle("/out/", http.StripPrefix("/out/", http.FileServer(http.Dir("out"))))

	// Static frontend.
	mux.Handle("/", http.FileServer(http.Dir("public")))

	fmt.Printf("http://127.0.0.1:%s\n", port)

	if err := http.ListenAndServe(":"+port, mux); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
