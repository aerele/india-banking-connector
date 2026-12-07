from urllib.parse import urlparse

import frappe


TOKEN_ENDPOINT_PATH = "/auth/oauth/v3/token"


def execute():
	connectors = frappe.get_all("Bank of Baroda Connector", pluck="name")

	for connector_name in connectors:
		doc = frappe.get_doc("Bank of Baroda Connector", connector_name)
		if not doc.api_endpoints:
			continue

		token_endpoint = next(
			(row for row in doc.api_endpoints if row.action == "oauth_token"), None
		)
		if token_endpoint and token_endpoint.url:
			continue

		base_url = doc.base_url
		if not base_url:
			payment_url = next(
				(
					row.url
					for row in doc.api_endpoints
					if row.action == "make_payment" and row.url
				),
				None,
			)
			endpoint_url = payment_url
			if not endpoint_url:
				continue
			parsed_url = urlparse(endpoint_url)
			base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"

		token_url = f"{base_url.rstrip('/')}{TOKEN_ENDPOINT_PATH}"
		if token_endpoint:
			token_endpoint.url = token_url
		else:
			doc.append(
				"api_endpoints",
				{"action": "oauth_token", "url": token_url},
			)
		doc.save()
