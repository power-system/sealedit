# sealedit-editor

External editor support for `sealedit`:

- `EditorSpec`: shell-free parsing of editor commands.
- Rule table: only terminal editors are allowed (vi, vim, nvim, nano,
  micro, helix, kak, ...); GUI editors, shells/interpreters and unknown
  programs are rejected.
- `EditorSession`: spawn and wait for the editor with a timeout; the
  plaintext is handed to the editor through a link in an isolated tmpdir.
