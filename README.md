<a href="https://polaris-id.org/"><picture><source media="(max-width: 640px)" srcset="docs/assets/door-tall-3a69b3c6.svg"><img src="docs/assets/door-9d4af891.svg" width="100%" alt="Polaris ID. Your ID is stuck in the past. This one isn’t."></picture></a>

<div align="center">

<h3 align="center"><a id="what-it-is"></a><picture><source media="(max-width: 640px)" srcset="docs/assets/name-tall-c94f6680.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/name-light-f0bd2958.svg"><img src="docs/assets/name-dark-71510be8.svg" width="467" alt="Identity token system."></picture></h3>

An authority signs it. You hold it.<br>Anyone can check the signature offline.

<a id="status"></a><a href="docs/reference/INTEROP.md"><picture><source media="(max-width: 640px)" srcset="docs/assets/proof-tall-295099e2.svg"><img src="docs/assets/proof-1b52f8b1.svg" width="100%" alt="16 outside implementations tested with the verifier. 8 wallets ran unmodified. 5 national wallet sandboxes have admitted Polaris."></picture></a><br><sub>The verifier: [polaris-oid4vp](packages/polaris-oid4vp)<br>The sandboxes: [Germany, Norway, Taiwan, Denmark, Romania](lab/EXTERNAL-NOUNS.md#external-relying-party--operator)</sub>

<h3 align="center"><a id="cryptography"></a><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/signed-light-09787db6.svg"><img src="docs/assets/signed-dark-8e4ce5bc.svg" width="107" alt="Signed"></picture></h3>

ML-DSA-65, from a post-quantum standard<br>published by NIST. A credential can<br>[move to a new algorithm](docs/design/multi-sig-migration.md).

<h3 align="center"><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/private-light-6c4820b3.svg"><img src="docs/assets/private-dark-90600a76.svg" width="119" alt="Private"></picture></h3>

A private check shows that your credential<br>is on the active list, without showing which<br>one it is. The check stores no credential ID.

<picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/star-light-78a897aa.svg"><img src="docs/assets/star-dark-c3afeb45.svg" width="320" alt=""></picture>

<a href="https://openid.net/certification/certified-oid4vp-haip-final/"><img src="docs/assets/openid-certified-mark-on-white.png" width="104" alt="OpenID Certified"></a><br><sub>polaris-oid4vp 1.0.0rc7 is OpenID Certified™ by Egor Khaklin<br>to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile<br>(sd_jwt_vc, direct_post.jwt), [listed by the OpenID Foundation](https://openid.net/certification/certified-oid4vp-haip-final/).</sub>

<h3 align="center"><a id="try-it"></a><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/install-light-64ffd782.svg"><img src="docs/assets/install-dark-fb323a97.svg" width="117" alt="Install"></picture></h3>

The [verifier for digital ID wallets](packages/polaris-oid4vp),<br>as a library or a server.

```bash
pip install polaris-oid4vp
```

<picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/star-light-78a897aa.svg"><img src="docs/assets/star-dark-c3afeb45.svg" width="320" alt=""></picture>

<a id="documentation"></a><a id="the-ten-guarantees"></a>[Documentation](docs/README.md)&nbsp; · &nbsp;[Architecture](docs/ARCHITECTURE-OVERVIEW.md)&nbsp; · &nbsp;[Integration](docs/INTEGRATION.md)<br>[Mission](MISSION.md)&nbsp; · &nbsp;[Security](SECURITY.md)&nbsp; · &nbsp;[Operability](docs/PRODUCTION-READINESS.md#operability-gate)<br>[Linux server](docs/operator/LINUX-SERVER.md)&nbsp; · &nbsp;[Kubernetes](docs/operator/KUBERNETES.md)

<img src="docs/assets/seal.svg" width="60" alt="The Khaklin Technologies owl">

<a id="license"></a><sub>[Apache License 2.0](LICENSE)<br>OpenID® and OpenID® Certified™ are trademarks of the<br>OpenID Foundation, used under its [certification terms](https://openid.net/certification/mark/).</sub>

</div>
