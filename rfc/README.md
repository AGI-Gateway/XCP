# Internet-Drafts

Two drafts, kept with the code they describe. **Neither has been submitted.** They have no
standing in the IETF and no review there.

| Draft | What it describes | Implemented |
|---|---|---|
| [`draft-xcp-trust-envelope-01`](draft-xcp-trust-envelope-01.txt) | XCP as this repository carries it: signed header fields over HTTP and TLS 1.3 | By the gateways, except the parts its Appendix A names |
| [`draft-agigateway-agentproto-xcp-00`](draft-agigateway-agentproto-xcp-00.txt) | The next step: TCP's method for connections between agents. Numbered actions, a seal over a stack of signed layers, and nesting | Only by the codec here, `xcp_segment.py`, and over QUIC by `xcp_quic.py` |

The second is written as input for the IETF's
[Agent Communication Protocols](https://datatracker.ietf.org/wg/agentproto/about/) group.

## The claim, and its limit

A protocol is a layer if it **encapsulates**: it wraps what is above it, and does not only
annotate it. XCP's credential commits to the method, the target and the body of the request it
carries, so the permission cannot be lifted off and put on another request. TLS secures the
**channel**; XCP states the authority for the **action** taken over it. It builds on OAuth 2.0
and does not replace it.

## Change a draft

The `.xml` is the source. The `.txt` is made from it:

```bash
pip install xml2rfc
xml2rfc --text rfc/draft-agigateway-agentproto-xcp-00.xml
python rfc/xcp_segment.py selftest
python tests/test_xcp_quic.py          # Section 9.2; needs aioquic
python tests/test_drafts.py            # the drafts say what the code does
```

## Before submitting

- The IETF wants a person as author. Put the name and address in the `<author>` element, and
  that name in the draft's own name (`draft-<surname>-agentproto-xcp-00`).
- Submission grants the IETF Trust rights under BCP 78, and requires disclosure of patents you
  know of (BCP 79).
