"""strix_handoff: generic hints per Strix product, never a production identifier."""

import re

from sokanzu import strix_handoff


class Result:
    def __init__(self, rows):
        self.rows = rows

    def __iter__(self):
        return iter(self.rows)

    def single(self):
        return self.rows[0]


class Session:
    """Answers the module's three queries from a fixed map of product -> pods and pod -> kinds."""

    def __init__(self, pods_by_product, imds_pods=(), cross_pods=()):
        self.pods_by_product, self.imds, self.cross = (
            pods_by_product,
            set(imds_pods),
            set(cross_pods),
        )

    def run(self, query, **params):
        if query == strix_handoff.PODS:
            return Result([{"id": pod} for pod in self.pods_by_product.get(params["product"], [])])
        if query == strix_handoff.IMDS:
            return Result([{"present": bool(self.imds & set(params["pods"]))}])
        if query == strix_handoff.CROSS_ACCOUNT:
            return Result([{"present": bool(self.cross & set(params["pods"]))}])
        raise AssertionError(query)


IDENTIFIER = re.compile(r"arn:aws|\b\d{12}\b|role/|cluster-|ip-\d+")


def test_every_product_gets_a_file_and_no_hint_means_empty(tmp_path):
    session = Session(
        {"storefront-api": ["pod-1"], "checkout-graphql": ["pod-2"]},
        imds_pods=["pod-1"],
    )
    found = strix_handoff.write_hypotheses(
        session,
        ["storefront-api", "checkout-graphql", "partner-portal"],
        tmp_path,
    )
    assert found == {
        "storefront-api": {"imds"},
        "checkout-graphql": set(),
        "partner-portal": None,
    }
    assert (tmp_path / "checkout-graphql.md").read_text() == ""
    assert (tmp_path / "partner-portal.md").read_text() == ""
    assert "metadata service" in (tmp_path / "storefront-api.md").read_text()


def test_both_kinds_render_in_a_fixed_order_and_end_with_a_blank_line():
    text = strix_handoff.render({"imds", "cross-account"})
    assert text.index("another AWS account") < text.index("metadata service")
    assert text.endswith("\n\n")


def test_hints_never_carry_identifiers_and_never_invite_metadata_requests():
    text = strix_handoff.render(set(strix_handoff.HINTS))
    assert not IDENTIFIER.search(text)
    assert "Never request 169.254.169.254" in text
    assert "Never try to obtain or use a cloud credential" in text


def test_products_file_takes_the_first_field_and_skips_comments(tmp_path):
    products = tmp_path / "strix-products.txt"
    products.write_text(
        "# comment\nstorefront-api https://storefront-api.staging.example.com/graphql\n\ncheckout-graphql\n"
    )
    assert strix_handoff.read_products(str(products)) == [
        "storefront-api",
        "checkout-graphql",
    ]
