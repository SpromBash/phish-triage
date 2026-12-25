"""Brands often impersonated, and the domains they really use. Not complete: extend it."""

BRANDS: dict[str, frozenset[str]] = {
    name: frozenset(domains.split())
    for name, domains in {
        "adobe": "adobe.com adobesign.com",
        "amazon": "amazon.com amazon.es amazon.co.uk amazon.de amazon.fr amazon.it amazonaws.com "
                  "amazon.ca amazon.com.mx amazon.nl amazon.dev",
        "apple": "apple.com",
        "bankinter": "bankinter.com bankinter.es",
        "bbva": "bbva.com bbva.es",
        "caixabank": "caixabank.com caixabank.es",
        "coinbase": "coinbase.com",
        "correos": "correos.es correos.com",
        "dhl": "dhl.com dhl.es dhl.de",
        "docusign": "docusign.com docusign.net",
        "dropbox": "dropbox.com dropboxmail.com",
        "ebay": "ebay.com ebay.es ebay.co.uk ebay.de",
        "facebook": "facebook.com facebookmail.com",
        "fedex": "fedex.com",
        "google": "google.com google.es google.co.uk google.dev",
        "icloud": "icloud.com",
        "instagram": "instagram.com",
        "linkedin": "linkedin.com",
        "microsoft": "microsoft.com microsoftonline.com microsoft365.com",
        "netflix": "netflix.com",
        "paypal": "paypal.com paypal.es paypal.me",
        "santander": "santander.com santander.es santander.co.uk bancosantander.es",
        "whatsapp": "whatsapp.com whatsapp.net",
    }.items()
}
