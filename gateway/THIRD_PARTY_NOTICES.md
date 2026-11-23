# Third-Party Notices: scangate gateway

This file lists third-party source code that is copied or adapted into the
`gateway/` source tree. It is separate from the Go module dependencies listed
in `gateway/LICENSE`, which keep their own license files in their modules.

## Go standard library: `mime/multipart`

- **Where:** `gateway/internal/api/http.go`, the multipart reader section
  (`formReader` and its helpers: `newFormReader`, `stickyErrorReader`,
  `formPart`, `nextPart`, `newPart`, `isFinalBoundary`,
  `isBoundaryDelimiterLine`, `skipLWSPChar`, `formPartBody`,
  `scanUntilBoundary`, `matchAfterPrefix`) and the `readStreamedForm` /
  `mimeHeaderSize` accounting that mirrors `Reader.ReadForm`.
- **Adapted from:** Go 1.27.3, `src/mime/multipart/multipart.go`
  (Copyright 2010 The Go Authors) and `src/mime/multipart/formdata.go`
  (Copyright 2011 The Go Authors).
- **Why:** zero-retention multipart uploads must stream into one tracked
  scratch copy while keeping the exact form limits of `ParseMultipartForm`.
- **License:** BSD 3-Clause, reproduced below.

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
