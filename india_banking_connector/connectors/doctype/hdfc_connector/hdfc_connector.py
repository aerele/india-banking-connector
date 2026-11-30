# Copyright (c) 2024, Aerele Technologies Private Limited and contributors
# For license information, please see license.txt

import base64
import json
import re

import frappe
import requests
from frappe import _
from frappe.utils import getdate

import india_banking_connector.utils as utils
from india_banking_connector.connectors.bank_connector import BankConnector
from india_banking_connector.india_banking_connector.doctype.bank_request_log.bank_request_log import (
	create_api_log,
)


class HDFCConnector(BankConnector):
	bank = "HDFC Bank"

	__all__ = ["initiate_payment", "get_payment_status", "fetch_beneficiary_name"]

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)

		self.bulk_transaction = kwargs.get("bulk_transaction", 0)
		self.doc = frappe._dict(kwargs.get("doc", {}))
		self.payment_doc = frappe._dict(kwargs.get("payment_doc", {}))

	@property
	def urls(self):
		if self.bulk_transaction:
			frappe.throw("Bulk transactions are not supported")

		return super().urls

	@property
	def headers(self):
		return {
			"apikey": self.get_password("client_key"),
			"scope": self.scope,
			"transactionId": utils.get_id(),
			"Content-Type": "application/jose",
			"Authorization": "Bearer " + self.get_oauth_token(),
		}

	def initiate_payment(self):
		payment_details = self.payment_doc if not self.bulk_transaction else self.doc
		unique_id = (
			self.payment_doc.name if not self.bulk_transaction else self.doc.name
		)

		if existing_payment_response := self.validate_duplicate_payments(
			unique_id=unique_id
		):
			return existing_payment_response

		url = self.urls.make_payment
		headers = self.headers
		payload = self.get_encrypted_payload(method="make_payment")

		response = requests.post(
			url, headers=headers, data=payload, cert=self.get_cert()
		)

		log_id = create_api_log(
			response,
			action="Initiate Payment",
			account_config=self.get_account_config("make_payment"),
			ref_doctype=payment_details.parenttype or payment_details.doctype,
			ref_docname=payment_details.parent or payment_details.name,
			unique_id=unique_id,
			connector=self,
		)

		return self.get_decrypted_response(
			response, method="make_payment", log_id=log_id
		)

	def get_payment_status(self):
		payment_details = self.payment_doc if not self.bulk_transaction else self.doc
		unique_id = (
			self.payment_doc.name if not self.bulk_transaction else self.doc.name
		)

		url = self.urls.payment_status
		headers = self.headers
		payload = self.get_encrypted_payload(method="payment_status")

		response = requests.post(
			url, headers=headers, data=payload, cert=self.get_cert()
		)

		log_id = create_api_log(
			response,
			action="Payment Status",
			account_config=self.get_account_config("payment_status"),
			ref_doctype=payment_details.parenttype or payment_details.doctype,
			ref_docname=payment_details.parent or payment_details.name,
			unique_id=unique_id,
			connector=self,
		)
		try:
			return self.get_decrypted_response(
				response, method="payment_status", log_id=log_id
			)
		except Exception as e:
			frappe.log_error(
				"Decryption Failed", frappe.get_traceback(with_context=True)
			)
			return {
				"status": "Request Failure",
				"message": str(e),
				"response": response,
			}

	def set_decrypted_response(self, log_id, response_data):
		if isinstance(response_data, str):
			response_data = json.loads(response_data)

		response_data = json.dumps(response_data, indent=4)

		super().set_decrypted_response(log_id, response_data)

	def get_decrypted_response(self, response, method, log_id=None):
		res_dict = frappe._dict({})
		if response.ok:
			jwe_decrypted = self.jwe_decrypt(
				response.text, self.get_file_content(self.private_key)
			)
			jws_verified = self.jws_verify(
				jwe_decrypted, self.get_file_content(self.public_key)
			)

			self.set_decrypted_response(log_id, jws_verified)
			self.get_formated_response(jws_verified, res_dict, method)
		else:
			res_dict.status = "Request Failure"
			res_dict.error = response.text
			if self.get("mark_expired_status_as_failed"):
				self.check_expired_payment(response, method, res_dict)

		return res_dict

	def check_expired_payment(self, response, method, res_dict):
		try:
			if method == "payment_status":
				error_response = json.loads(response.text)
				if errors := error_response.get("errors"):
					error_code = errors[0].get("code")
					if error_code == "611081":
						msg, sts = self.get_status_description(error_code)
						res_dict.payment_status = "PROCESSED"
						res_dict.summary_details = {
							self.payment_doc.name: {
								"status": sts,
								"message": msg,
							}
						}
		except Exception:
			# ignoring the exception
			pass

	def get_formated_response(self, data, res_dict, method):
		if isinstance(data, str):
			data = json.loads(data)

		data = frappe._dict(data)

		if method == "make_payment":
			if data.get("Transaction", "") in ["Accepted"]:
				res_dict.payment_status = "ACCEPTED"
				res_dict.message = data.get("Transaction") or "Payment Accepted"
				res_dict.summary_details = {
					self.payment_doc.name: {"payment_status": "Accepted"}
				}

		elif method == "payment_status":
			msg, utr, sts = self.get_msg_utr_number(data)

			res_dict.payment_status = "PROCESSED" if sts != "" else "FAILED"
			res_dict.summary_details = {
				self.payment_doc.name: {
					"status": sts,
					"utr_number": utr,
					"message": msg,
				}
			}

	def get_msg_utr_number(self, data):
		if "ALL_RECORDS" in data and data["ALL_RECORDS"]:
			record = data["ALL_RECORDS"][0] or {}

			if record:
				if "TXN_STATUS" in record and record["TXN_STATUS"]:
					utr = record.get("UTR_NO", None) or record.get("TXN_REFERENCE_NO")
					if (
						not utr
						and record["TXN_STATUS"] == "Processed"
						and record["TRANSFER_TYPE"] == "Intra Bank Transfer"
					):
						utr = record.get(
							"PAYMENTREFNO"
						)

					msg, sts = self.get_status_description(record.get("OD_STATUS"))
					return msg, utr, sts
			else:
				raise Exception(f"Error in processing payment status: {data}")
			return

	def get_encrypted_payload(self, method):
		headers = {"typ": "JWS", "kid": self.generate_kid(self.sign_key)}
		jws_signed = self.sign_jws(
			self.get_account_config(method),
			self.get_file_content(self.private_key),
			headers,
		)

		return self.jwe_encrypt(
			jws_signed,
			self.get_file_content(self.public_key),
			kid=self.generate_kid(self.public_key),
		)

	def get_account_config(self, method):
		conector_doc = self
		payment_details = self.payment_doc if not self.bulk_transaction else self.doc

		mode_of_transfer = (
			"Intra Bank Transfer"
			if "A2A" in payment_details.mode_of_transfer
			else payment_details.mode_of_transfer
		)
		bene_name = re.sub(
			r"[^a-zA-Z\s]", "", payment_details.party_name or payment_details.party
		)[:50]
		if method == "make_payment":
			return {
				"LOGIN_ID": conector_doc.login_id,
				"INPUT_GCIF": conector_doc.scope,
				"TRANSFER_TYPE_DESC": mode_of_transfer,
				"BENE_BANK": self.clean_string(payment_details.bank),
				"INPUT_DEBIT_AMOUNT": str(payment_details.amount),
				"INPUT_VALUE_DATE": getdate().strftime("%d/%m/%Y"),
				"TRANSACTION_TYPE": "SINGLE",
				"INPUT_DEBIT_ORG_ACC_NO": self.clean_string(
					conector_doc.account_number
				),
				"INPUT_BUSINESS_PROD": conector_doc.business_prod,
				"BENE_ID": "",
				"BENE_ACC_NAME": bene_name,
				"BENE_ACC_NO": self.clean_string(payment_details.bank_account_no),
				"BENE_TYPE": "ADHOC",
				"BENE_BRANCH": payment_details.branch or payment_details.branch_code,
				"BENE_IDN_CODE": payment_details.branch_code,
				"EMAIL_ADDR_VIEW": payment_details.email,
				"PAYMENT_REF_NO": payment_details.name,
			}
		elif method == "payment_status":
			return {
				"LOGIN_ID": conector_doc.login_id,
				"INPUT_GCIF": conector_doc.scope,
				"TXNDATE": getdate(payment_details.payment_date).strftime("%Y-%m-%d"),
				"FILTER1_VALUE_TXT": mode_of_transfer,
				"CBX_API_REF_NO": payment_details.name,
			}

	def get_oauth_token(self):
		params = {"grant_type": "client_credentials", "scope": self.scope}

		auth_string = (
			self.get_password("client_key") + ":" + self.get_password("client_secret")
		)
		encoded_credintial = "Basic " + base64.b64encode(auth_string.encode()).decode()

		headers = {
			"Content-Type": "application/x-www-form-urlencoded",
			"Authorization": encoded_credintial,
		}
		try:
			response = requests.post(
				self.urls.oauth_token,
				params=params,
				headers=headers,
				cert=self.get_cert(),
			)

			create_api_log(response, action="Get OAuth Token", connector=self)

			if not response.ok:
				frappe.throw(
					_("Authentication failed: {0}").format(
						response.text or response.status_code
					)
				)
			token = response.json().get("access_token")
			if not token:
				frappe.throw(
					_("Authentication succeeded but no access token was returned.")
				)
			return token

		except requests.exceptions.SSLError:
			frappe.log_error("Oauth Failed", frappe.get_traceback(with_context=True))
			frappe.throw(
				_(
					"Connection failed due to a certificate mismatch. Verify the certificate and try again."
				)
			)
		except Exception:
			frappe.log_error("Oauth Failed", frappe.get_traceback(with_context=True))
			frappe.throw(
				_(
					"Connection failed. Unable to authenticate with the connector. Please verify your credentials"
				)
			)

	def get_cert(self):
		return (
			self.get_file_relative_path(self.cert_file),
			self.get_file_relative_path(self.private_key),
		)

	def get_transaction_history(self):
		return "Transaction History Not Implemented"

	def get_balance(self):
		return "Balance Not Implemented"

	def get_status_description(self, od_status):
		return {
			"CI": ("Cancel Requested", "Pending"),
			"D": ("Deleted", "Rejected"),
			"EX": ("Expired", "Failed"),
			"IO": ("Pending Additional Approval", "Pending"),
			"LK": ("Parked", "Pending"),
			"RA": ("Pending Approval", "Pending"),
			"RE": ("Rejected by Entitlement", "Rejected"),
			"RN": ("Rule Setup Required", "Pending"),
			"RO": ("Rejected by Verifier / Approver", "Rejected"),
			"RR": ("Pending Release", "Pending"),
			"RV": ("Pending Verification", "Pending"),
			"TXBVSU": ("Transaction Business Validation Successful", "Pending"),
			"TXCOMP": ("Payment Completed", "Processed"),
			"TXDBPR": ("Debit in progress", "Pending"),
			"TXPDST": ("Pending for Settlement", "Processed"),
			"TXREJE": ("Payment Rejected", "Rejected"),
			"TXVLSU": ("Processed", "Processed"),
			"TXWRHD": ("Payment Warehoused", "Pending"),
			"TXAWRB": ("Transaction Awaiting Rebulking", "Pending"),
			"TXEXPD": ("Transaction Expired", "Failed"),
			"611081": (
				"Transaction Expired: The requested transaction doesnot follow 7 day criteria",
				"Failed",
			),
			"TXSIP": ("Settlement in Progress", "Pending"),
			"DEBFL": ("Debit Failed", "Failed"),
			"DEBREJE": ("Debit Rejected", "Rejected"),
			"MANREJE": ("Manually Rejected", "Rejected"),
		}.get(od_status, (f"{od_status} Description Not Available", ""))

	def fetch_beneficiary_name(self, account_number=None, ifsc_code=None):
		"""
		Fetch registered beneficiary name from HDFC Bank via 2-step handshake:
		Step 1: cbx-getBeneLookupRefNo -> returns NPCI_UNQ_ID
		Step 2: cbx-fetchBeneLookupName -> returns BENE_NAME
		"""
		import datetime
		import time

		payment_details = self.payment_doc if not self.bulk_transaction else self.doc
		acc_no = self.clean_string(
			account_number
			or payment_details.get("account_number")
			or payment_details.get("bank_account_no")
		)
		ifsc = self.clean_string(
			ifsc_code
			or payment_details.get("ifsc_code")
			or payment_details.get("branch_code")
		).upper()

		ref_no = f"REF{int(time.time())}"[-15:]
		today_str = datetime.datetime.now().strftime("%d-%m-%Y")

		# Environment configuration: Use connector production credentials by default,
		# or UAT credentials when testing flag is checked
		if self.testing:
			gcif = "CBXMGRT3"
			login_id = "MAKER"
			base = "https://api.hdfcuat.bank.in"
		else:
			gcif = self.scope
			login_id = self.login_id
			base = (
				self.base_url.rstrip("/")
				if self.base_url and "tryitout" not in self.base_url
				else "https://api.hdfcbank.com"
			)

		# Step 1: Handshake (cbx-getBeneLookupRefNo)
		step1_payload = {
			"INPUT_GCIF": gcif,
			"LOGIN_ID": login_id,
			"BENE_ACC_NO": acc_no,
			"IFSC_CODE": ifsc,
			"CUST_REF_NO": ref_no,
			"DATE": today_str,
		}

		headers = {"typ": "JWS", "kid": self.generate_kid(self.sign_key)}
		jws_signed1 = self.sign_jws(
			step1_payload,
			self.get_file_content(self.private_key),
			headers,
		)
		encrypted_payload1 = self.jwe_encrypt(
			jws_signed1,
			self.get_file_content(self.public_key),
			kid=self.generate_kid(self.public_key),
		)

		step1_url = (
			self.urls.get("get_bene_lookup_ref")
			or f"{base}/api/v1/cbx-getBeneLookupRefNo"
		)
		req_headers = {
			"apikey": self.get_password("client_key"),
			"scope": self.scope,
			"transactionId": ref_no,
			"Content-Type": "application/jose",
			"Authorization": "Bearer " + self.get_oauth_token(),
		}

		resp1 = requests.post(
			step1_url,
			headers=req_headers,
			data=encrypted_payload1,
			cert=self.get_cert(),
			timeout=30,
		)

		create_api_log(
			resp1,
			action="Get Bene Lookup Ref No (Step 1)",
			connector=self,
		)

		if not resp1.ok:
			err_detail = resp1.text
			try:
				jwe_dec = self.jwe_decrypt(resp1.text, self.get_file_content(self.private_key))
				err_detail = self.jws_verify(jwe_dec, self.get_file_content(self.public_key))
			except Exception:
				pass
			return {
				"status": "Request Failure",
				"error": err_detail,
				"response": resp1,
			}

		jwe_decrypted1 = self.jwe_decrypt(
			resp1.text, self.get_file_content(self.private_key)
		)
		jws_verified1 = self.jws_verify(
			jwe_decrypted1, self.get_file_content(self.public_key)
		)
		step1_res = (
			json.loads(jws_verified1)
			if isinstance(jws_verified1, str)
			else jws_verified1
		)

		npci_id = step1_res.get("NPCI_UNQ_ID")
		if not npci_id:
			return {
				"status": "Failed",
				"error": step1_res.get("STATUS") or "No NPCI Unique ID returned in handshake",
				"raw_response": step1_res,
			}

		# Step 2: Fetch Bene Name (cbx-fetchBeneLookupName)
		step2_payload = {
			"INPUT_GCIF": gcif,
			"LOGIN_ID": login_id,
			"CUST_REF_NO": ref_no,
			"DATE": today_str,
			"NPCI_UNQ_ID": npci_id,
		}

		jws_signed2 = self.sign_jws(
			step2_payload,
			self.get_file_content(self.private_key),
			headers,
		)
		encrypted_payload2 = self.jwe_encrypt(
			jws_signed2,
			self.get_file_content(self.public_key),
			kid=self.generate_kid(self.public_key),
		)

		step2_url = (
			self.urls.get("fetch_bene_name")
			or f"{base}/api/v1/cbx-fetchBeneLookupName"
		)
		resp2 = requests.post(
			step2_url,
			headers=req_headers,
			data=encrypted_payload2,
			cert=self.get_cert(),
			timeout=30,
		)

		log_id = create_api_log(
			resp2,
			action="Fetch Bene Name (Step 2)",
			connector=self,
		)

		if not resp2.ok:
			err_detail = resp2.text
			try:
				jwe_dec = self.jwe_decrypt(resp2.text, self.get_file_content(self.private_key))
				err_detail = self.jws_verify(jwe_dec, self.get_file_content(self.public_key))
			except Exception:
				pass
			return {
				"status": "Request Failure",
				"error": err_detail,
				"response": resp2,
			}

		jwe_decrypted2 = self.jwe_decrypt(
			resp2.text, self.get_file_content(self.private_key)
		)
		jws_verified2 = self.jws_verify(
			jwe_decrypted2, self.get_file_content(self.public_key)
		)
		self.set_decrypted_response(log_id, jws_verified2)

		step2_res = (
			json.loads(jws_verified2)
			if isinstance(jws_verified2, str)
			else jws_verified2
		)
		bene_name = (
			step2_res.get("BENE_NAME")
			or step2_res.get("BENE_ACC_NAME")
			or step2_res.get("BENEFICIARY_NAME")
			or step2_res.get("beneName")
		)

		return {
			"status": "Success",
			"registered_name": (bene_name or "").strip(),
			"npci_unq_id": npci_id,
			"raw_response": step2_res,
		}

