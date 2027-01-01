class CveConverter:
    """The same identifiers as those that the imports accept."""

    regex = "CVE-[0-9]{4}-[0-9]{4,12}"

    def to_python(self, value):
        return value

    def to_url(self, value):
        return value
