import requests
import csv
import concurrent.futures
import time
import threading
import re

# API Endpoints
MITRE_API_URL = "https://cveawg.mitre.org/api/cve/"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# NVD API Key
NVD_API_KEY = ""

kev_data_cache = {}
rate_limit_lock = threading.Lock()

def load_cisa_kev():
    """Loads the entire CISA KEV catalog into a dictionary for instant fallback lookups."""
    print("[*] Downloading CISA KEV Catalog into memory...")
    try:
        response = requests.get(CISA_KEV_URL, timeout=15)
        response.raise_for_status()
        data = response.json()
        
        for vuln in data.get("vulnerabilities", []):
            cve_id = vuln.get("cveID")
            if cve_id:
                kev_data_cache[cve_id] = {
                    "Title": vuln.get("vulnerabilityName", "N/A"),
                    "Vendor": vuln.get("vendorProject", "N/A"),
                    "Product": vuln.get("product", "N/A")
                }
        print(f"[*] Successfully loaded {len(kev_data_cache)} authoritative KEV records.\n")
    except Exception as e:
        print(f"[-] Failed to load CISA KEV Catalog: {e}\n")

def extract_from_mitre(data):
    """Attempt to extract data from MITRE's AWG JSON format."""
    cna = data.get("containers", {}).get("cna", {})
    title = cna.get("title", "N/A")
    vendor = "N/A"
    product = "N/A"
    
    affected = cna.get("affected", [])
    if affected and isinstance(affected, list):
        first = affected[0]
        vendor = first.get("vendor", "N/A")
        product = first.get("product", "N/A")
        
    return title, vendor, product

def extract_from_nvd(cve_id):
    """Fetch and extract data from NVD API using a RegEx CPE parser."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    
    if not NVD_API_KEY:
        with rate_limit_lock:
            time.sleep(6)
            
    try:
        response = requests.get(f"{NVD_API_URL}{cve_id}", headers=headers, timeout=15)
        response.raise_for_status()
        
        # 1. Parse Title via JSON
        data = response.json()
        title = "N/A"
        vulns = data.get("vulnerabilities", [])
        if vulns:
            cve_data = vulns[0].get("cve", {})
            for desc in cve_data.get("descriptions", []):
                if desc.get("lang") == "en":
                    title = desc.get("value")
                    break
                    
        # 2. Parse Vendor and Product via RegEx
        vendor = "N/A"
        product = "N/A"
        
        cpe_pattern = re.compile(r"cpe:2\.3:[ao]:([^:]+):([^:]+)")
        match = cpe_pattern.search(response.text)
        
        if match:
            vendor = match.group(1).replace('_', ' ').title()
            product = match.group(2).replace('_', ' ').title()
            
        return title, vendor, product
        
    except Exception as e:
        print(f"  [!] NVD fallback failed for {cve_id}: {e}")
        return "N/A", "N/A", "N/A"

def fetch_cve_data(cve_id):
    """Main worker function routing through MITRE -> CISA KEV -> NVD."""
    try:
        # Step 1: Hit MITRE
        response = requests.get(f"{MITRE_API_URL}{cve_id}", timeout=10)
        response.raise_for_status()
        mitre_data = response.json()
        
        title, vendor, product = extract_from_mitre(mitre_data)
        source = "MITRE"
        
        # Define what constitutes "missing" data
        missing_values = ["n/a", "unknown", "", "none"]
        
        # Step 2: CISA KEV Fallback (Instant Memory Lookup)
        if (title.lower() in missing_values or vendor.lower() in missing_values or product.lower() in missing_values):
            if cve_id in kev_data_cache:
                kev_record = kev_data_cache[cve_id]
                
                if title.lower() in missing_values and kev_record["Title"] != "N/A":
                    title = kev_record["Title"]
                if vendor.lower() in missing_values and kev_record["Vendor"] != "N/A":
                    vendor = kev_record["Vendor"]
                if product.lower() in missing_values and kev_record["Product"] != "N/A":
                    product = kev_record["Product"]
                    
                source = "MITRE + CISA KEV"

        # Step 3: NVD RegEx Fallback (API Call)
        if (title.lower() in missing_values or vendor.lower() in missing_values or product.lower() in missing_values):
            nvd_title, nvd_vendor, nvd_product = extract_from_nvd(cve_id)
            
            if title.lower() in missing_values and nvd_title != "N/A":
                title = nvd_title
            if vendor.lower() in missing_values and nvd_vendor != "N/A":
                vendor = nvd_vendor
            if product.lower() in missing_values and nvd_product != "N/A":
                product = nvd_product
                
            source = "MITRE + NVD"
            
        return {
            "CVE-ID": cve_id,
            "Title": title.strip().replace('\n', ' ') if title else "N/A",
            "Vendor": vendor,
            "Product": product,
            "Source": source,
            "Status": "Success"
        }
        
    except Exception as e:
        return {"CVE-ID": cve_id, "Title": "N/A", "Vendor": "N/A", "Product": "N/A", "Source": "N/A", "Status": f"Failed: {e}"}

def main():
    # Load CISA KEV into memory before starting threads
    load_cisa_kev()
    
    cve_list = [
		"CVE-2020-10148",
		"CVE-2020-10181",
		"CVE-2020-10770",
		"CVE-2020-10807",
		"CVE-2020-11514",
		"CVE-2020-11651",
		"CVE-2020-11710",
		"CVE-2020-11738",
		"CVE-2020-11975",
		"CVE-2020-12145",
		"CVE-2020-12720",
		"CVE-2020-13167",
		"CVE-2020-13379",
		"CVE-2020-13405",
		"CVE-2020-13937",
		"CVE-2020-13942",
		"CVE-2020-14179",
		"CVE-2020-1472",
		"CVE-2020-14750",
		"CVE-2020-14882",
		"CVE-2020-15415",
		"CVE-2020-15505",
		"CVE-2020-16846",
		"CVE-2020-17456",
		"CVE-2020-17496",
		"CVE-2020-17505",
		"CVE-2020-17506",
		"CVE-2020-17519",
		"CVE-2020-17523",
		"CVE-2020-1938",
		"CVE-2020-1943",
		"CVE-2020-2103",
		"CVE-2020-25078",
		"CVE-2020-25213",
		"CVE-2020-25506",
		"CVE-2020-26413",
		"CVE-2020-26879",
		"CVE-2020-26919",
		"CVE-2020-27838",
		"CVE-2020-3187",
		"CVE-2020-35476",
		"CVE-2020-3580",
		"CVE-2020-3811",
		"CVE-2020-4006",
		"CVE-2020-4427",
		"CVE-2020-5847",
		"CVE-2020-5902",
		"CVE-2020-6207",
		"CVE-2020-6287",
		"CVE-2020-7209",
		"CVE-2020-7247",
		"CVE-2020-7961",
		"CVE-2020-8194",
		"CVE-2020-8191",
		"CVE-2020-8209",
		"CVE-2020-8271",
		"CVE-2020-8656",
		"CVE-2020-9054",
		"CVE-2020-9496",
		"CVE-2020-9757",
		"CVE-2021-20124",
		"CVE-2021-20323",
		"CVE-2021-21799",
		"CVE-2021-21800",
		"CVE-2021-21801",
		"CVE-2021-21975",
		"CVE-2021-21985",
		"CVE-2021-22122",
		"CVE-2021-22145",
		"CVE-2021-22175",
		"CVE-2021-22214",
		"CVE-2021-22502",
		"CVE-2021-22986",
		"CVE-2021-24931",
		"CVE-2021-25161",
		"CVE-2021-26084",
		"CVE-2021-26085",
		"CVE-2021-26086",
		"CVE-2021-26855",
		"CVE-2021-27561",
		"CVE-2021-27905",
		"CVE-2021-29484",
		"CVE-2021-30128",
		"CVE-2021-31581",
		"CVE-2021-31589",
		"CVE-2021-31755",
		"CVE-2021-32030",
		"CVE-2021-33044",
		"CVE-2021-33045",
		"CVE-2021-33558",
		"CVE-2021-33766",
		"CVE-2021-34187",
		"CVE-2021-34473",
		"CVE-2021-35395",
		"CVE-2021-35464",
		"CVE-2021-35464",
		"CVE-2022-22954",
		"CVE-2021-36260",
		"CVE-2021-36380",
		"CVE-2021-37415",
		"CVE-2021-38647",
		"CVE-2021-39144",
		"CVE-2021-39226",
		"CVE-2021-40323",
		"CVE-2021-40438",
		"CVE-2021-40539",
		"CVE-2021-40870",
		"CVE-2021-41277",
		"CVE-2021-41349",
		"CVE-2021-41773",
		"CVE-2021-42013",
		"CVE-2021-42237",
		"CVE-2021-43778",
		"CVE-2021-43798",
		"CVE-2021-44077",
		"CVE-2021-44228",
		"CVE-2021-44228",
		"CVE-2021-45232",
		"CVE-2021-45382",
		"CVE-2021-46424",
		"CVE-2022-0165",
		"CVE-2022-0271",
		"CVE-2022-0434",
		"CVE-2022-0540",
		"CVE-2022-0543",
		"CVE-2022-0594",
		"CVE-2022-0656",
		"CVE-2022-1388",
		"CVE-2022-21587",
		"CVE-2022-22242",
		"CVE-2022-22954",
		"CVE-2022-22954",
		"CVE-2022-22963",
		"CVE-2022-22965",
		"CVE-2022-22972",
		"CVE-2022-23131",
		"CVE-2022-23134",
		"CVE-2022-23227",
		"CVE-2022-24121",
		"CVE-2022-24816",
		"CVE-2022-25322",
		"CVE-2022-26134",
		"CVE-2022-26138",
		"CVE-2022-26148",
		"CVE-2022-27593",
		"CVE-2022-27926",
		"CVE-2022-29303",
		"CVE-2022-29464",
		"CVE-2022-29548",
		"CVE-2022-30525",
		"CVE-2022-31137",
		"CVE-2022-31474",
		"CVE-2022-31656",
		"CVE-2022-31711",
		"CVE-2022-31814",
		"CVE-2022-32430",
		"CVE-2022-33891",
		"CVE-2022-35405",
		"CVE-2022-35493",
		"CVE-2022-35914",
		"CVE-2022-36553",
		"CVE-2022-36642",
		"CVE-2022-36804",
		"CVE-2022-37056",
		"CVE-2022-37061",
		"CVE-2022-40022",
		"CVE-2022-40684",
		"CVE-2022-40870",
		"CVE-2022-40881",
		"CVE-2022-41040",
		"CVE-2022-4140",
		"CVE-2022-41840",
		"CVE-2022-43769",
		"CVE-2022-44149",
		"CVE-2022-44877",
		"CVE-2022-47501",
		"CVE-2022-47615",
		"CVE-2022-47986",
		"CVE-2023-0099",
		"CVE-2023-0126",
		"CVE-2023-0236",
		"CVE-2023-1389",
		"CVE-2023-1698",
		"CVE-2023-20198",
		"CVE-2023-2059",
		"CVE-2023-20887",
		"CVE-2023-21554",
		"CVE-2023-21839",
		"CVE-2023-22463",
		"CVE-2023-22515",
		"CVE-2023-22518",
		"CVE-2023-22527",
		"CVE-2023-23333",
		"CVE-2023-23752",
		"CVE-2023-24488",
		"CVE-2023-25194",
		"CVE-2023-25280",
		"CVE-2023-25717",
		"CVE-2023-26255",
		"CVE-2023-26256",
		"CVE-2023-26258",
		"CVE-2023-26360",
		"CVE-2023-27350",
		"CVE-2023-27524",
		"CVE-2023-28432",
		"CVE-2023-29357",
		"CVE-2023-29489",
		"CVE-2023-30804",
		"CVE-2023-31059",
		"CVE-2023-32235",
		"CVE-2023-3368",
		"CVE-2023-34127",
		"CVE-2023-34960",
		"CVE-2023-34993",
		"CVE-2023-35078",
		"CVE-2023-35082",
		"CVE-2023-35708",
		"CVE-2023-35813",
		"CVE-2023-35843",
		"CVE-2023-36845",
		"CVE-2023-3710",
		"CVE-2023-3722",
		"CVE-2023-3765",
		"CVE-2023-37679",
		"CVE-2023-38205",
		"CVE-2023-38646",
		"CVE-2023-38950",
		"CVE-2023-39143",
		"CVE-2023-39600",
		"CVE-2023-41266",
		"CVE-2023-41474",
		"CVE-2023-41892",
		"CVE-2023-42344",
		"CVE-2023-42346",
		"CVE-2023-42793",
		"CVE-2023-43177",
		"CVE-2023-43208",
		"CVE-2023-43261",
		"CVE-2023-43472",
		"CVE-2023-4450",
		"CVE-2023-4568",
		"CVE-2023-4634",
		"CVE-2023-46589",
		"CVE-2023-46589",
		"CVE-2023-46732",
		"CVE-2023-46805",
		"CVE-2023-47565",
		"CVE-2023-47643",
		"CVE-2023-48023",
		"CVE-2023-48396",
		"CVE-2023-48788",
		"CVE-2023-48795",
		"CVE-2023-49070",
		"CVE-2023-49103",
		"CVE-2023-49785",
		"CVE-2023-50164",
		"CVE-2023-50290",
		"CVE-2023-50968",
		"CVE-2023-51467",
		"CVE-2023-54335",
		"CVE-2023-5877",
		"CVE-2023-6023",
		"CVE-2024-0012",
		"CVE-2024-0012",
		"CVE-2024-0195",
		"CVE-2024-0235",
		"CVE-2024-0692",
		"CVE-2024-0769",
		"CVE-2024-10044",
		"CVE-2024-10486",
		"CVE-2024-10914",
		"CVE-2024-10915",
		"CVE-2024-11305",
		"CVE-2024-11680",
		"CVE-2024-11868",
		"CVE-2024-1212",
		"CVE-2024-12856",
		"CVE-2024-12987",
		"CVE-2024-1709",
		"CVE-2024-1709",
		"CVE-2024-20419",
		"CVE-2024-2053",
		"CVE-2024-20767",
		"CVE-2024-22263",
		"CVE-2024-22319",
		"CVE-2024-23055",
		"CVE-2024-23692",
		"CVE-2024-2389",
		"CVE-2024-23897",
		"CVE-2024-23897",
		"CVE-2024-23917",
		"CVE-2024-24919",
		"CVE-2024-25153",
		"CVE-2024-25735",
		"CVE-2024-26026",
		"CVE-2024-26291",
		"CVE-2024-27198",
		"CVE-2024-27199",
		"CVE-2024-27348",
		"CVE-2024-27564",
		"CVE-2024-28987",
		"CVE-2024-28995",
		"CVE-2024-29198",
		"CVE-2024-29269",
		"CVE-2024-29824",
		"CVE-2024-29973",
		"CVE-2024-3080",
		"CVE-2024-31621",
		"CVE-2024-31848",
		"CVE-2024-31849",
		"CVE-2024-31850",
		"CVE-2024-31851",
		"CVE-2024-31982",
		"CVE-2024-32113",
		"CVE-2024-32238",
		"CVE-2024-32399",
		"CVE-2024-32640",
		"CVE-2024-3272",
		"CVE-2024-32735",
		"CVE-2024-32736",
		"CVE-2024-32737",
		"CVE-2024-32738",
		"CVE-2024-32739",
		"CVE-2024-33112",
		"CVE-2024-33605",
		"CVE-2024-3400",
		"CVE-2024-3400",
		"CVE-2024-34102",
		"CVE-2024-34470",
		"CVE-2024-36104",
		"CVE-2024-36401",
		"CVE-2024-36857",
		"CVE-2024-36858",
		"CVE-2024-36991",
		"CVE-2024-3721",
		"CVE-2024-38475",
		"CVE-2024-38819",
		"CVE-2024-38856",
		"CVE-2024-39719",
		"CVE-2024-39907",
		"CVE-2024-40348",
		"CVE-2024-4040",
		"CVE-2024-41140",
		"CVE-2024-41710",
		"CVE-2024-41713",
		"CVE-2024-42852",
		"CVE-2024-45195",
		"CVE-2024-45216",
		"CVE-2024-4577",
		"CVE-2024-46938",
		"CVE-2024-48248",
		"CVE-2024-48455",
		"CVE-2024-48766",
		"CVE-2024-4879",
		"CVE-2024-4879",
		"CVE-2024-5217",
		"CVE-2024-4885",
		"CVE-2024-4956",
		"CVE-2024-50340",
		"CVE-2024-50603",
		"CVE-2024-50623",
		"CVE-2024-50623",
		"CVE-2024-51378",
		"CVE-2024-51378",
		"CVE-2024-51378",
		"CVE-2024-51542",
		"CVE-2024-51567",
		"CVE-2024-51977",
		"CVE-2024-5217",
		"CVE-2024-5276",
		"CVE-2024-52875",
		"CVE-2024-5334",
		"CVE-2024-53675",
		"CVE-2024-53677",
		"CVE-2024-53704",
		"CVE-2024-53704",
		"CVE-2024-54085",
		"CVE-2024-5483",
		"CVE-2024-55550",
		"CVE-2024-55591",
		"CVE-2024-56145",
		"CVE-2024-56512",
		"CVE-2024-57186",
		"CVE-2024-57727",
		"CVE-2024-58258",
		"CVE-2024-5910",
		"CVE-2024-5947",
		"CVE-2024-6047",
		"CVE-2024-6235",
		"CVE-2024-6424",
		"CVE-2024-6587",
		"CVE-2024-6922",
		"CVE-2024-7008",
		"CVE-2024-7029",
		"CVE-2024-7120",
		"CVE-2024-7339",
		"CVE-2024-7591",
		"CVE-2024-7593",
		"CVE-2024-7928",
		"CVE-2024-7954",
		"CVE-2024-8181",
		"CVE-2024-8529",
		"CVE-2024-8752",
		"CVE-2024-8883",
		"CVE-2024-8956",
		"CVE-2024-8963",
		"CVE-2024-9441",
		"CVE-2024-9463",
		"CVE-2024-9474",
		"CVE-2024-9617",
		"CVE-2024-9916",
		"CVE-2025-0107",
		"CVE-2025-0108",
		"CVE-2025-0108",
		"CVE-2025-0133",
		"CVE-2025-0868",
		"CVE-2025-10035",
		"CVE-2025-10090",
		"CVE-2025-11371",
		"CVE-2025-11953",
		"CVE-2025-12101",
		"CVE-2025-12480",
		"CVE-2025-1316",
		"CVE-2025-13956",
		"CVE-2025-14611",
		"CVE-2025-1595",
		"CVE-2025-1661",
		"CVE-2025-1974",
		"CVE-2025-2011",
		"CVE-2025-20362",
		"CVE-2025-2264",
		"CVE-2025-2294",
		"CVE-2025-23049",
		"CVE-2025-24893",
		"CVE-2025-25257",
		"CVE-2025-2636",
		"CVE-2025-2746",
		"CVE-2025-2747",
		"CVE-2025-27505",
		"CVE-2025-27636",
		"CVE-2025-27649",
		"CVE-2025-2775",
		"CVE-2025-2776",
		"CVE-2025-2777",
		"CVE-2025-27888",
		"CVE-2025-28367",
		"CVE-2025-29306",
		"CVE-2025-29925",
		"CVE-2025-29927",
		"CVE-2025-30208",
		"CVE-2025-30220",
		"CVE-2025-30372",
		"CVE-2025-31125",
		"CVE-2025-31161",
		"CVE-2025-31324",
		"CVE-2025-31486",
		"CVE-2025-32355",
		"CVE-2025-32429",
		"CVE-2025-32430",
		"CVE-2025-32432",
		"CVE-2025-3248",
		"CVE-2025-32813",
		"CVE-2025-32814",
		"CVE-2025-32969",
		"CVE-2025-34027",
		"CVE-2025-34028",
		"CVE-2025-34030",
		"CVE-2025-34035",
		"CVE-2025-34043",
		"CVE-2025-34067",
		"CVE-2025-34068",
		"CVE-2025-34073",
		"CVE-2025-34095",
		"CVE-2025-34101",
		"CVE-2025-34117",
		"CVE-2025-34152",
		"CVE-2025-34299",
		"CVE-2025-34300",
		"CVE-2025-36604",
		"CVE-2025-37164",
		"CVE-2025-4008",
		"CVE-2025-4009",
		"CVE-2025-4123",
		"CVE-2025-41243",
		"CVE-2025-41646",
		"CVE-2025-42999",
		"CVE-2025-4388",
		"CVE-2025-4427",
		"CVE-2025-45607",
		"CVE-2025-45854",
		"CVE-2025-45857",
		"CVE-2025-46109",
		"CVE-2025-46271",
		"CVE-2025-4632",
		"CVE-2025-46554",
		"CVE-2025-46616",
		"CVE-2025-47812",
		"CVE-2025-47916",
		"CVE-2025-48828",
		"CVE-2025-49001",
		"CVE-2025-49132",
		"CVE-2025-49493",
		"CVE-2025-4978",
		"CVE-2025-5086",
		"CVE-2025-51482",
		"CVE-2025-52472",
		"CVE-2025-52665",
		"CVE-2025-52688",
		"CVE-2025-53118",
		"CVE-2025-53558",
		"CVE-2025-53833",
		"CVE-2025-5394",
		"CVE-2025-54125",
		"CVE-2025-54236",
		"CVE-2025-54254",
		"CVE-2025-54782",
		"CVE-2025-55182",
		"CVE-2025-55730",
		"CVE-2025-55747",
		"CVE-2025-55748",
		"CVE-2025-56266",
		"CVE-2025-5777",
		"CVE-2025-57788",
		"CVE-2025-57822",
		"CVE-2025-58360",
		"CVE-2025-59049",
		"CVE-2025-59474",
		"CVE-2025-6103",
		"CVE-2025-61882",
		"CVE-2025-61884",
		"CVE-2025-6205",
		"CVE-2025-62169",
		"CVE-2025-63207",
		"CVE-2025-64095",
		"CVE-2025-64446",
		"CVE-2025-64446",
		"CVE-2025-66472",
		"CVE-2025-7346",
		"CVE-2025-8868",
		"CVE-2025-9985",
		"CVE-2026-0926",
		"CVE-2026-1281",
		"CVE-2026-1603",
		"CVE-2026-22812",
		"CVE-2026-23482",
		"CVE-2026-23744",
		"CVE-2026-24061",
		"CVE-2026-24128",
		"CVE-2026-24423",
		"CVE-2026-27971",
		"CVE-2026-32596",
		"CVE-2026-34197",
		"CVE-2026-35616",
		"CVE-2026-39808",
		"CVE-2026-40887",
		"CVE-2026-42271"
    ]
    
    output_filename = "cve_data_enriched_v2.csv"
    results = []
    
    # Threading logic
    threads = 10 if NVD_API_KEY else 3
    print(f"Fetching data for {len(cve_list)} CVEs...")
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_cve = {executor.submit(fetch_cve_data, cve): cve for cve in cve_list}
        
        for future in concurrent.futures.as_completed(future_to_cve):
            result = future.result()
            results.append(result)
            if result["Status"] == "Success":
                print(f"[+] Processed {result['CVE-ID']} (Used: {result['Source']})")
            else:
                print(f"[-] Danger Will Robinson: {result['CVE-ID']} - {result['Status']}")

    # Write to CSV
    print(f"\nWriting results to {output_filename}...")
    headers = ["CVE-ID", "Title", "Vendor", "Product", "Source", "Status"]
    with open(output_filename, mode='w', newline='', encoding='utf-8') as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=headers)
        writer.writeheader()
        writer.writerows(results)
        
    print("Done!")

if __name__ == "__main__":
    main()