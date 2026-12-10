"""Generates and checks vectors for how keripy verifies a credential, from the pinned keripy.

Records what keripy's ``Schemer`` makes of schemas and of JSON checked against one, and what one
``Verifier`` over two issuers makes of each credential offered, with what it knew at the time.
keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run from the repository
root:

    uv sync --locked --project tools/keripy-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/keripy-vectors \\
        python tools/keripy-vectors/verifier_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import json
import pathlib
import sys

from keri.app import habbing
from keri.core import coring, scheming, serdering, signing
from keri.core.eventing import SealEvent
from keri.help import helping
from keri.vc import proving
from keri.vdr import credentialing, verifying

from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-10"
STAMP = "2021-01-01T00:00:00.000000+00:00"
HOLDER = "EGK216v1yguLfex4YRFnG7k1sXRjh3OKY7QqzdKsx7df"
FIXTURE = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "verifier-keripy" / "v1.json"


def credential_schema(title, attributes, required, edges=False):
    """A schema shaped as the vLEI ones: `a` is a SAID or a closed block."""
    properties = {
        "v": {"type": "string"},
        "d": {"type": "string"},
        "u": {"type": "string"},
        "i": {"type": "string"},
        "ri": {"type": "string"},
        "s": {"type": "string"},
        "a": {"oneOf": [
            {"type": "string"},
            {"$ref": "#/$defs/attributes"},
        ]},
    }
    if edges:
        properties["e"] = {"type": "object"}
    return {
        "$id": "",
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": title,
        "type": "object",
        "credentialType": title.replace(" ", ""),
        "version": "1.0.0",
        "properties": properties,
        "additionalProperties": False,
        "required": ["v", "d", "i", "ri", "s", "a"] + (["e"] if edges else []),
        "$defs": {"attributes": {
            "type": "object",
            "properties": {
                "d": {"type": "string"},
                "i": {"type": "string"},
                "dt": {"type": "string", "format": "date-time"},
                **attributes,
            },
            "additionalProperties": False,
            "required": ["d", "dt"] + required,
        }},
    }


def outcome(action):
    """What keripy made of `action`: its answer, or the class of the error it raised."""
    try:
        return "Accepted", action()
    except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
        return type(error).__name__, None


def schemas():
    far = scheming.Schemer(sed=credential_schema(
        "Legal Entity", {"LEI": {"type": "string", "minLength": 20, "maxLength": 20}}, ["LEI"]))
    near = scheming.Schemer(sed=credential_schema(
        "Engagement", {"role": {"type": "string", "enum": ["officer", "agent"]}, "level": {"type": "integer"}},
        ["role"], edges=True))

    def read(name, about, raw):
        verdict, schemer = outcome(lambda: scheming.Schemer(raw=raw))
        return {"name": name, "about": about, "raw": raw.decode("utf-8"), "keripy": verdict,
                "said": schemer.said if schemer else None}

    wrong = dict(far.sed, title="Another")
    nameless = {label: value for label, value in far.sed.items() if label != "$id"}
    # A schema with a valid SAID that is not a JSON Schema.
    unusable = scheming.Schemer(sed={"$id": "", "type": "object"}, verify=False)
    unusable = dict(unusable.sed, type=12)
    unusable["$id"] = coring.Saider(sad=dict(unusable), label="$id").qb64
    read_back = [
        read("far", "The schema of the credentials chained to.", far.raw),
        read("near", "The schema of the credentials that chain.", near.raw),
        read("indented", "The first schema, indented.", json.dumps(far.sed, indent=2).encode()),
        read("another_title", "The first schema with its title changed and its `$id` kept.",
             json.dumps(wrong, separators=(",", ":")).encode()),
        read("no_id", "The first schema without its `$id`.", json.dumps(nameless, separators=(",", ":")).encode()),
        read("not_a_schema", "A `type` that is a number, under its own SAID.",
             json.dumps(unusable, separators=(",", ":")).encode()),
        read("not_json", "Bytes that are not JSON.", b'{"$id":'),
    ]

    def value(**fields):
        block = {"d": "", "dt": STAMP, **fields}
        return {"v": "ACDC10JSON000000_", "d": "", "i": HOLDER, "ri": HOLDER, "s": far.said, "a": block}

    values = [
        ("conforming", value(i=HOLDER, LEI="5493001KJTIIGC8Y1R17")),
        ("without_an_issuee", value(LEI="5493001KJTIIGC8Y1R17")),
        ("attributes_as_a_said", dict(value(), a=HOLDER)),
        ("required_attribute_missing", value(i=HOLDER)),
        ("attribute_too_short", value(LEI="5493")),
        ("attribute_of_another_type", value(LEI=5493001)),
        ("attribute_not_in_the_schema", value(LEI="5493001KJTIIGC8Y1R17", more="x")),
        ("field_not_in_the_schema", dict(value(LEI="5493001KJTIIGC8Y1R17"), e={})),
        ("required_field_missing", {k: v for k, v in value(LEI="5493001KJTIIGC8Y1R17").items() if k != "ri"}),
        ("timestamp_that_is_no_date", dict(value(LEI="5493001KJTIIGC8Y1R17"),
                                           a={"d": "", "dt": "yesterday", "LEI": "5493001KJTIIGC8Y1R17"})),
    ]
    validations = []
    for name, instance in values:
        raw = json.dumps(instance, separators=(",", ":")).encode()
        verdict, _ = outcome(lambda raw=raw: far.verify(raw))
        validations.append({"name": name, "schema": far.said, "json": raw.decode("utf-8"), "keripy": verdict})
    verdict, _ = outcome(lambda: far.verify(b'{"v":'))
    validations.append({"name": "not_json", "schema": far.said, "json": '{"v":', "keripy": verdict})
    return far, near, read_back, validations


class World:
    """Two issuers, their registries and one keripy ``Verifier``."""

    def __init__(self, hby, far, near):
        self.hby = hby
        self.far, self.near = far, near
        self.regery = credentialing.Regery(hby=hby, name="verifier", temp=True)
        self.verifier = verifying.Verifier(hby=hby, reger=self.regery.reger)
        self.habs, self.registries = {}, {}
        for name, nonce in (("authority", "AHSNDV3ABI6U8OIgKaj3aky91ZpNL54I5_7-qwtC6q2s"),
                            ("issuer", "ABSNDV3ABI6U8OIgKaj3aky91ZpNL54I5_7-qwtC6q2s")):
            hab = hby.makeHab(name=name, transferable=True)
            registry = self.regery.makeRegistry(prefix=hab.pre, name=name, noBackers=True, nonce=nonce)
            self.anchor(hab, registry, registry.regk, 0, registry.regd)
            self.habs[name], self.registries[name] = hab, registry
        self.credentials, self.held_schemas, self.steps = {}, [], []

    def anchor(self, hab, registry, pre, number, said):
        hab.interact(data=[SealEvent(pre, f"{number:x}", said)._asdict()])
        registry.anchorMsg(pre=pre, regd=said, seqner=coring.Seqner(sn=hab.kever.sn),
                           saider=coring.Saider(qb64=hab.kever.serder.said))
        self.regery.processEscrows()

    def make(self, by, schema, data, recipient=None, source=None):
        creder = proving.credential(schema=schema.said, issuer=self.habs[by].pre, data=dict(data, dt=STAMP),
                                    recipient=recipient, status=self.registries[by].regk, source=source)
        self.credentials[creder.said] = (by, creder)
        return creder

    def issue(self, creder):
        by, _ = self.credentials[creder.said]
        iss = self.registries[by].issue(said=creder.said, dt=STAMP)
        self.anchor(self.habs[by], self.registries[by], iss.pre, 0, iss.said)
        return creder

    def revoke(self, creder):
        by, _ = self.credentials[creder.said]
        rev = self.registries[by].revoke(said=creder.said, dt=STAMP)
        self.anchor(self.habs[by], self.registries[by], rev.pre, 1, rev.said)

    def hold(self, schema):
        self.verifier.resolver.add(schema.said, schema.raw)
        self.held_schemas.append(schema.said)

    def offer(self, name, about, creder):
        """Offers a credential to keripy's verifier and records what it knew and answered."""
        statuses = {}
        for said, (_, known) in self.credentials.items():
            tever = self.regery.reger.tevers.get(known.regi)
            state = tever.vcState(said) if tever is not None else None
            if state is not None:
                statuses[said] = "Revoked" if state.et == "rev" else "Issued"
        held = [said for said in self.credentials if self.regery.reger.saved.get(keys=said) is not None]
        seal = (coring.Prefixer(qb64=creder.said), coring.Seqner(sn=0), coring.Saider(qb64=creder.said))
        verdict, _ = outcome(lambda: self.verifier.processCredential(creder, *seal))
        self.steps.append({
            "name": name, "about": about, "credential": creder.raw.decode("utf-8"), "said": creder.said,
            "statuses": statuses, "held": held, "schemas": list(self.held_schemas), "keripy": verdict,
        })


def edge(to, **fields):
    return {"d": "", "far": {"n": to.said, **fields}}


def scenario(far, near):
    helping.nowIso8601 = lambda: STAMP
    with habbing.openHby(name="verifier", temp=True, salt=signing.Salter(raw=b"0123456789abcdef").qb64) as hby:
        world = World(hby, far, near)
        issuer = world.habs["issuer"].pre
        lei = {"LEI": "5493001KJTIIGC8Y1R17"}
        role = {"role": "officer"}

        entity = world.make("authority", far, lei, recipient=issuer)
        world.offer("before_its_issuance", "A credential its registry does not hold yet.", entity)
        world.issue(entity)
        world.offer("before_its_schema", "The credential, issued, its schema not held.", entity)
        world.hold(far)
        world.hold(near)
        world.offer("issued", "The credential, issued, its schema held.", entity)

        short = world.issue(world.make("authority", far, {"LEI": "5493"}, recipient=issuer))
        world.offer("not_of_its_schema", "A credential whose attribute is shorter than its schema allows.", short)

        def chained(by, to, data=role, **fields):
            return world.issue(world.make(by, near, data, recipient=HOLDER, source=edge(to, **fields)))

        world.offer("chained", "A credential of the issuer with an edge to the first.", chained("issuer", entity))
        world.offer("chained_i2i", "The edge says `I2I` and names the first's schema.",
                    chained("issuer", entity, o="I2I", s=far.said))
        world.offer("chained_ni2i", "The edge says `NI2I`.", chained("issuer", entity, o="NI2I"))
        world.offer("chained_unknown_operator", "The edge's operator is none keripy knows.",
                    chained("issuer", entity, o="X2X"))
        world.offer("chained_by_another", "A credential of the authority, to which the first was not issued.",
                    chained("authority", entity))
        world.offer("chained_by_another_ni2i", "The same, the edge saying `NI2I`.",
                    chained("authority", entity, o="NI2I"))
        world.offer("chained_di2i", "The edge says `DI2I`.", chained("issuer", entity, o="DI2I"))
        world.offer("chained_to_another_schema", "The edge names a schema the first is not of.",
                    chained("issuer", entity, s=near.said))
        world.offer("chained_to_one_refused", "An edge to the credential refused for its schema.",
                    chained("issuer", short))

        unissued = world.make("authority", far, dict(lei, LEI="5493001KJTIIGC8Y1R18"), recipient=issuer)
        world.offer("chained_to_one_not_held", "An edge to a credential not offered yet.", chained("issuer", unissued))

        public = world.issue(world.make("authority", far, lei))
        world.offer("issued_to_nobody", "A credential naming no issuee.", public)
        world.offer("chained_to_nobodys", "An edge to it.", chained("issuer", public))
        world.offer("chained_to_nobodys_i2i", "An edge to it saying `I2I`.", chained("issuer", public, o="I2I"))

        flat = world.issue(world.make("issuer", near, role, recipient=HOLDER, source={"d": "", "far": entity.said}))
        world.offer("edge_that_is_text", "An edge that is the SAID alone.", flat)
        nameless = world.issue(world.make("issuer", near, role, recipient=HOLDER,
                                          source={"d": "", "far": {"s": far.said}}))
        world.offer("edge_without_a_node", "An edge naming no credential.", nameless)

        # The attributes changed and only the credential's own SAID computed again.
        sad = dict(entity.sad, a=dict(entity.sad["a"], LEI="5493001KJTIIGC8Y1R19"))
        stale = serdering.SerderACDC(sad=sad, makify=True)
        world.credentials[stale.said] = ("authority", stale)
        world.issue(stale)
        world.offer("attributes_changed", "The first with an attribute changed and only its own SAID made again.",
                    stale)

        last = chained("issuer", entity, data={"role": "agent"})
        world.revoke(entity)
        world.offer("revoked", "The first, revoked.", entity)
        world.offer("chained_to_one_revoked", "An edge to it.", last)
        return {"issuer": issuer, "authority": world.habs["authority"].pre, "holder": HOLDER, "steps": world.steps}


def build():
    far, near, read_back, validations = schemas()
    return {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/core/scheming.py", "src/keri/vdr/verifying.py", "src/keri/vc/proving.py"],
        "schemas": read_back,
        "validations": validations,
        "verifier": scenario(far, near),
    }


def main():
    text = json.dumps(build(), indent=2) + "\n"
    if "--write" in sys.argv:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(text, encoding="utf-8")
    elif "--check" in sys.argv:
        if FIXTURE.read_text(encoding="utf-8") != text:
            sys.exit(f"{FIXTURE} differs from what the pinned keripy generates")
    else:
        sys.exit("usage: verifier_keripy.py --write | --check")


if __name__ == "__main__":
    main()
