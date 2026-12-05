# File upload

> Distilled from RedCat skill: `file-upload` (reference, repo license
> unavailable). This is our own checklist, not upstream text.

## Hypotheses

- The server trusts the filename, extension, MIME type, or magic bytes.
- Path traversal in the filename writes outside the upload directory.
- SVG/HTML uploads are served inline and execute in the app origin.
- The upload is stored in a public bucket or served without
  `Content-Disposition: attachment`.
- Image processing (ImageMagick, Ghostscript, ffmpeg) is reachable.
- Archive extraction allows zip-slip or symlink traversal.
- The presigned URL is not scoped to the user, content type, or size.
- A race lets you replace another user's object or bypass a scan.

## Checks

1. Upload a benign file and inspect the stored URL, headers, and bucket.
2. Try extension/MIME/magic-byte mismatches: `.svg`, `.html`, `.php`, `.jsp`,
   `.phtml`, double extension, trailing dot/space, null byte.
3. Try filename traversal: `../../x`, encoded variants, and long names.
4. Upload SVG with a script/onload and HTML with a script; load the stored URL
   in a browser and check execution and `Content-Type`.
5. Try a zip with `../` entries and a symlink; do not overwrite system files.
6. Try content-type override on the presigned PUT and a public-read ACL.
7. Check whether the upload is scanned, renamed, or served from a separate
   origin; test the scan race only with a harmless payload.

## Evidence

- Stored URL and response headers.
- Browser execution or server-side effect.
- For traversal, a canary file path you control.
- No web shells, no persistence, no third-party data.

## Harness modules

`fileupload`, `upload_xss`, `cloud`, `infra`, `path_probe`.
