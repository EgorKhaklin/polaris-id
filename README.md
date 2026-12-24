<a href="https://polaris-id.org/"><picture><source media="(max-width: 640px)" srcset="docs/assets/door-tall-3a69b3c6.svg"><img src="docs/assets/door-9d4af891.svg" width="100%" alt="Polaris ID. Your ID is stuck in the past. This one isn’t."></picture></a>

### <a id="what-it-is"></a>Identity token system.

With Polaris ID, an authority signs the credential. You hold it. Anyone can check the signature offline.

A private check shows that your credential is on the active list, without showing which one it is. The check stores no credential ID.

<a id="cryptography"></a>The signature is ML-DSA-65, from a post-quantum standard published by NIST, and a credential can [move to a new algorithm](docs/design/multi-sig-migration.md).

<a id="status"></a>The [verifier for digital ID wallets](packages/polaris-oid4vp) has been tested with [16 outside implementations](docs/reference/INTEROP.md); eight wallets ran unmodified. [OID4VCgo](https://gitlab.com/idfoundry/oid4vcgo/-/blob/main/conformance/README.md#interop-with-polaris-oid4vp), an outside project, runs it in its own CI every day. [Five national wallet sandboxes](lab/EXTERNAL-NOUNS.md#external-relying-party--operator) have admitted Polaris: Germany, Norway, Taiwan, Denmark and Romania.

<a href="https://openid.net/certification/certified-oid4vp-haip-final/"><img src="docs/assets/openid-certified-mark-on-white.png" align="right" width="96" alt="OpenID Certified"></a>`polaris-oid4vp 1.0.0rc7` is OpenID Certified™ by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile (`sd_jwt_vc`, `direct_post.jwt`), [listed by the OpenID Foundation](https://openid.net/certification/certified-oid4vp-haip-final/).<br clear="right">

<a id="try-it"></a>Install the verifier, as a library or a server:

```bash
pip install polaris-oid4vp
```

<a id="documentation"></a><a id="the-ten-guarantees"></a>[Documentation](docs/README.md)&nbsp;· [Architecture](docs/ARCHITECTURE-OVERVIEW.md)&nbsp;· [Integration](docs/INTEGRATION.md)&nbsp;· [Security](SECURITY.md)&nbsp;· [Mission](MISSION.md)&nbsp;· [Linux server](docs/operator/LINUX-SERVER.md)&nbsp;· [Kubernetes](docs/operator/KUBERNETES.md)&nbsp;· [Operability](docs/PRODUCTION-READINESS.md#operability-gate)

<div align="center">

<img src="docs/assets/seal.svg" width="56" alt="The Khaklin Technologies owl">

<a id="license"></a><sub>[Apache License 2.0](LICENSE). OpenID® and OpenID® Certified™ are trademarks of the OpenID Foundation, used under its [certification terms](https://openid.net/certification/mark/).</sub>

</div>
