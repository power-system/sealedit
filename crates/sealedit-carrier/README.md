# sealedit-carrier

Linux memfd-backed plaintext carrier for `sealedit`.

Implements the `sealedit_core::carrier::Carrier` trait: plaintext is
written directly into an anonymous memfd (no extra heap copy is
retained), the descriptor is sealed against writes and resizing, and the
plaintext is read back with an integrity check after the editor session.
