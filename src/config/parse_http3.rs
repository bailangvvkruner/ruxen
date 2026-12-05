//! The `http3*` and `quic_*` directives of `ngx_http_v3_module` and
//! `ngx_quic_module`, at http and server level; unset server settings
//! inherit from http.

use std::path::{Path, PathBuf};

use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http3Conf {
    /// `http3 on|off` (default `on` in nginx when `listen … quic` is used).
    pub enabled: Option<bool>,
    /// `http3_hq on|off` (default `off`).
    pub hq: Option<bool>,
    /// `http3_max_concurrent_streams` (default 128).
    pub max_concurrent_streams: Option<u32>,
    /// `http3_stream_buffer_size` (default 64k): initial stream receive window.
    pub stream_buffer_size: Option<u64>,
    /// `quic_active_connection_id_limit` (default 2; RFC 9000 minimum is 2).
    pub active_connection_id_limit: Option<u64>,
    /// `quic_retry on|off` (default `off`): stateless address validation.
    pub retry: Option<bool>,
    /// `quic_gso on|off` (default `off`): `UDP_SEGMENT` generic segmentation offload.
    pub gso: Option<bool>,
    /// `quic_bpf on|off`: `SO_ATTACH_REUSEPORT_CBPF` CID packet steering.
    pub bpf: Option<bool>,
    /// `quic_host_key file`: persistent key material for stateless reset and retry tokens.
    pub host_key: Option<PathBuf>,
}

impl Http3Conf {
    pub(crate) fn takes(name: &str) -> bool {
        matches!(
            name,
            "http3"
                | "http3_hq"
                | "http3_max_concurrent_streams"
                | "http3_stream_buffer_size"
                | "quic_active_connection_id_limit"
                | "quic_retry"
                | "quic_gso"
                | "quic_bpf"
                | "quic_host_key"
        )
    }

    pub(crate) fn inherit(&self, parent: &Http3Conf) -> Http3Conf {
        Http3Conf {
            enabled: self.enabled.or(parent.enabled),
            hq: self.hq.or(parent.hq),
            max_concurrent_streams: self
                .max_concurrent_streams
                .or(parent.max_concurrent_streams),
            stream_buffer_size: self.stream_buffer_size.or(parent.stream_buffer_size),
            active_connection_id_limit: self
                .active_connection_id_limit
                .or(parent.active_connection_id_limit),
            retry: self.retry.or(parent.retry),
            gso: self.gso.or(parent.gso),
            bpf: self.bpf.or(parent.bpf),
            host_key: self.host_key.clone().or_else(|| parent.host_key.clone()),
        }
    }

    pub(crate) fn parse(
        &mut self,
        lx: &Lexer,
        args: &[String],
        conf_prefix: Option<&Path>,
    ) -> Result<(), Error> {
        let name = args[0].as_str();
        match name {
            "http3" => {
                if self.enabled.is_some() {
                    return Err(Error::Duplicate("http3"));
                }
                self.enabled = Some(parse_on_off_args(&args[1..], "http3")?);
            }
            "http3_hq" => {
                if self.hq.is_some() {
                    return Err(Error::Duplicate("http3_hq"));
                }
                let on = parse_on_off_args(&args[1..], "http3_hq")?;
                if on {
                    compat::ignored(lx, args);
                }
                self.hq = Some(on);
            }
            "http3_max_concurrent_streams" => {
                if self.max_concurrent_streams.is_some() {
                    return Err(Error::Duplicate("http3_max_concurrent_streams"));
                }
                let [_, val] = args else {
                    return Err(Error::BadValue {
                        what: "http3_max_concurrent_streams",
                        got: args[1..].join(" "),
                    });
                };
                let n =
                    val.parse::<u32>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| Error::BadValue {
                            what: "http3_max_concurrent_streams",
                            got: val.clone(),
                        })?;
                self.max_concurrent_streams = Some(n);
            }
            "http3_stream_buffer_size" => {
                if self.stream_buffer_size.is_some() {
                    return Err(Error::Duplicate("http3_stream_buffer_size"));
                }
                let [_, val] = args else {
                    return Err(Error::BadValue {
                        what: "http3_stream_buffer_size",
                        got: args[1..].join(" "),
                    });
                };
                let n = parse_size_bytes(val)
                    .filter(|&n| n > 0 && n < (1 << 62))
                    .ok_or_else(|| Error::BadValue {
                        what: "http3_stream_buffer_size",
                        got: val.clone(),
                    })?;
                self.stream_buffer_size = Some(n);
            }
            "quic_active_connection_id_limit" => {
                if self.active_connection_id_limit.is_some() {
                    return Err(Error::Duplicate("quic_active_connection_id_limit"));
                }
                let [_, val] = args else {
                    return Err(Error::BadValue {
                        what: "quic_active_connection_id_limit",
                        got: args[1..].join(" "),
                    });
                };
                // RFC 9000 §18.2 and ngx_quic_module require >= 2.
                let n = val
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| (2..(1 << 62)).contains(&n))
                    .ok_or_else(|| Error::BadValue {
                        what: "quic_active_connection_id_limit",
                        got: val.clone(),
                    })?;
                self.active_connection_id_limit = Some(n);
            }
            "quic_retry" => {
                if self.retry.is_some() {
                    return Err(Error::Duplicate("quic_retry"));
                }
                self.retry = Some(parse_on_off_args(&args[1..], "quic_retry")?);
            }
            "quic_gso" => {
                if self.gso.is_some() {
                    return Err(Error::Duplicate("quic_gso"));
                }
                self.gso = Some(parse_on_off_args(&args[1..], "quic_gso")?);
            }
            "quic_bpf" => {
                if self.bpf.is_some() {
                    return Err(Error::Duplicate("quic_bpf"));
                }
                self.bpf = Some(parse_on_off_args(&args[1..], "quic_bpf")?);
            }
            "quic_host_key" => {
                if self.host_key.is_some() {
                    return Err(Error::Duplicate("quic_host_key"));
                }
                let [_, path] = args else {
                    return Err(Error::MissingArg("quic_host_key"));
                };
                self.host_key = Some(resolve_conf_path(conf_prefix, PathBuf::from(path)));
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}
