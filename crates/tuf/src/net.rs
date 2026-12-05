//! Which addresses count as public: a list of one's own is never fetched from a private,
//! loopback, link-local or CGNAT address. The rule lives in `policy::net`, shared with the
//! cosign transport.

pub use policy::net::is_public;
