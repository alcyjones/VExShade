"""Países, continentes e preferências de localização de saída (Fase 4).

Fonte dos códigos/nomes: ISO 3166-1 (alpha-2) com nomes em pt-BR e classificação por continente.
Usado para:
- montar os seletores de saída por continente/país/cidade na página web;
- normalizar e validar ``exit_pref`` das sessões (``all``, ``countries``, ``region``/continente, ``city``);
- comparar a preferência com o GeoIP observado (Tor) ou com metadados de gateway/proxy estático.

Sem dependências externas e sem consultas de rede.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

CONTINENT_NAMES: dict[str, str] = {
    "AF": "África",
    "AN": "Antártida",
    "AS": "Ásia",
    "EU": "Europa",
    "NA": "América do Norte",
    "OC": "Oceania",
    "SA": "América do Sul",
}

# código ISO 3166-1 alpha-2 -> {name (pt-BR), continent}
COUNTRIES: dict[str, dict[str, str]] = {
    "AD": {
        "name": "Andorra",
        "continent": "EU"
    },
    "AE": {
        "name": "Emirados Árabes Unidos",
        "continent": "AS"
    },
    "AF": {
        "name": "Afeganistão",
        "continent": "AS"
    },
    "AG": {
        "name": "Antígua e Barbuda",
        "continent": "NA"
    },
    "AI": {
        "name": "Anguila",
        "continent": "NA"
    },
    "AL": {
        "name": "Albânia",
        "continent": "EU"
    },
    "AM": {
        "name": "Armênia",
        "continent": "AS"
    },
    "AO": {
        "name": "Angola",
        "continent": "AF"
    },
    "AQ": {
        "name": "Antártida",
        "continent": "NA"
    },
    "AR": {
        "name": "Argentina",
        "continent": "SA"
    },
    "AS": {
        "name": "Samoa Americana",
        "continent": "OC"
    },
    "AT": {
        "name": "Áustria",
        "continent": "EU"
    },
    "AU": {
        "name": "Austrália",
        "continent": "OC"
    },
    "AW": {
        "name": "Aruba",
        "continent": "NA"
    },
    "AX": {
        "name": "Ilhas Aland",
        "continent": "EU"
    },
    "AZ": {
        "name": "Azerbaijão",
        "continent": "AS"
    },
    "BA": {
        "name": "Bósnia e Herzegovina",
        "continent": "EU"
    },
    "BB": {
        "name": "Barbados",
        "continent": "NA"
    },
    "BD": {
        "name": "Bangladesh",
        "continent": "AS"
    },
    "BE": {
        "name": "Bélgica",
        "continent": "EU"
    },
    "BF": {
        "name": "Burquina Faso",
        "continent": "AF"
    },
    "BG": {
        "name": "Bulgária",
        "continent": "EU"
    },
    "BH": {
        "name": "Bahrein",
        "continent": "AS"
    },
    "BI": {
        "name": "Burundi",
        "continent": "AF"
    },
    "BJ": {
        "name": "Benin",
        "continent": "AF"
    },
    "BL": {
        "name": "São Bartolomeu",
        "continent": "NA"
    },
    "BM": {
        "name": "Bermudas",
        "continent": "NA"
    },
    "BN": {
        "name": "Brunei",
        "continent": "AS"
    },
    "BO": {
        "name": "Bolívia",
        "continent": "SA"
    },
    "BQ": {
        "name": "Países Baixos Caribenhos",
        "continent": "NA"
    },
    "BR": {
        "name": "Brasil",
        "continent": "SA"
    },
    "BS": {
        "name": "Bahamas",
        "continent": "NA"
    },
    "BT": {
        "name": "Butão",
        "continent": "AS"
    },
    "BV": {
        "name": "Ilha Bouvet",
        "continent": "SA"
    },
    "BW": {
        "name": "Botsuana",
        "continent": "AF"
    },
    "BY": {
        "name": "Bielorrússia",
        "continent": "EU"
    },
    "BZ": {
        "name": "Belize",
        "continent": "NA"
    },
    "CA": {
        "name": "Canadá",
        "continent": "NA"
    },
    "CC": {
        "name": "Ilhas Cocos (Keeling)",
        "continent": "OC"
    },
    "CD": {
        "name": "Congo - Kinshasa",
        "continent": "AF"
    },
    "CF": {
        "name": "República Centro-Africana",
        "continent": "AF"
    },
    "CG": {
        "name": "República do Congo",
        "continent": "AF"
    },
    "CH": {
        "name": "Suíça",
        "continent": "EU"
    },
    "CI": {
        "name": "Costa do Marfim",
        "continent": "AF"
    },
    "CK": {
        "name": "Ilhas Cook",
        "continent": "OC"
    },
    "CL": {
        "name": "Chile",
        "continent": "SA"
    },
    "CM": {
        "name": "Camarões",
        "continent": "AF"
    },
    "CN": {
        "name": "China",
        "continent": "AS"
    },
    "CO": {
        "name": "Colômbia",
        "continent": "SA"
    },
    "CR": {
        "name": "Costa Rica",
        "continent": "NA"
    },
    "CU": {
        "name": "Cuba",
        "continent": "NA"
    },
    "CV": {
        "name": "Cabo Verde",
        "continent": "AF"
    },
    "CW": {
        "name": "Curaçao",
        "continent": "NA"
    },
    "CX": {
        "name": "Ilha Christmas",
        "continent": "OC"
    },
    "CY": {
        "name": "Chipre",
        "continent": "AS"
    },
    "CZ": {
        "name": "Tchéquia",
        "continent": "EU"
    },
    "DE": {
        "name": "Alemanha",
        "continent": "EU"
    },
    "DJ": {
        "name": "Djibuti",
        "continent": "AF"
    },
    "DK": {
        "name": "Dinamarca",
        "continent": "EU"
    },
    "DM": {
        "name": "Dominica",
        "continent": "NA"
    },
    "DO": {
        "name": "República Dominicana",
        "continent": "NA"
    },
    "DZ": {
        "name": "Argélia",
        "continent": "AF"
    },
    "EC": {
        "name": "Equador",
        "continent": "SA"
    },
    "EE": {
        "name": "Estônia",
        "continent": "EU"
    },
    "EG": {
        "name": "Egito",
        "continent": "AF"
    },
    "EH": {
        "name": "Saara Ocidental",
        "continent": "AF"
    },
    "ER": {
        "name": "Eritreia",
        "continent": "AF"
    },
    "ES": {
        "name": "Espanha",
        "continent": "EU"
    },
    "ET": {
        "name": "Etiópia",
        "continent": "AF"
    },
    "FI": {
        "name": "Finlândia",
        "continent": "EU"
    },
    "FJ": {
        "name": "Fiji",
        "continent": "OC"
    },
    "FK": {
        "name": "Ilhas Malvinas",
        "continent": "SA"
    },
    "FM": {
        "name": "Micronésia",
        "continent": "OC"
    },
    "FO": {
        "name": "Ilhas Faroe",
        "continent": "EU"
    },
    "FR": {
        "name": "França",
        "continent": "EU"
    },
    "GA": {
        "name": "Gabão",
        "continent": "AF"
    },
    "GB": {
        "name": "Reino Unido",
        "continent": "EU"
    },
    "GD": {
        "name": "Granada",
        "continent": "NA"
    },
    "GE": {
        "name": "Geórgia",
        "continent": "AS"
    },
    "GF": {
        "name": "Guiana Francesa",
        "continent": "SA"
    },
    "GG": {
        "name": "Guernsey",
        "continent": "EU"
    },
    "GH": {
        "name": "Gana",
        "continent": "AF"
    },
    "GI": {
        "name": "Gibraltar",
        "continent": "EU"
    },
    "GL": {
        "name": "Groenlândia",
        "continent": "NA"
    },
    "GM": {
        "name": "Gâmbia",
        "continent": "AF"
    },
    "GN": {
        "name": "Guiné",
        "continent": "AF"
    },
    "GP": {
        "name": "Guadalupe",
        "continent": "NA"
    },
    "GQ": {
        "name": "Guiné Equatorial",
        "continent": "AF"
    },
    "GR": {
        "name": "Grécia",
        "continent": "EU"
    },
    "GS": {
        "name": "Ilhas Geórgia do Sul e Sandwich do Sul",
        "continent": "SA"
    },
    "GT": {
        "name": "Guatemala",
        "continent": "NA"
    },
    "GU": {
        "name": "Guam",
        "continent": "OC"
    },
    "GW": {
        "name": "Guiné-Bissau",
        "continent": "AF"
    },
    "GY": {
        "name": "Guiana",
        "continent": "SA"
    },
    "HK": {
        "name": "Hong Kong, RAE da China",
        "continent": "AS"
    },
    "HM": {
        "name": "Ilhas Heard e McDonald",
        "continent": "OC"
    },
    "HN": {
        "name": "Honduras",
        "continent": "NA"
    },
    "HR": {
        "name": "Croácia",
        "continent": "EU"
    },
    "HT": {
        "name": "Haiti",
        "continent": "NA"
    },
    "HU": {
        "name": "Hungria",
        "continent": "EU"
    },
    "ID": {
        "name": "Indonésia",
        "continent": "AS"
    },
    "IE": {
        "name": "Irlanda",
        "continent": "EU"
    },
    "IL": {
        "name": "Israel",
        "continent": "AS"
    },
    "IM": {
        "name": "Ilha de Man",
        "continent": "EU"
    },
    "IN": {
        "name": "Índia",
        "continent": "AS"
    },
    "IO": {
        "name": "Território Britânico do Oceano Índico",
        "continent": "AF"
    },
    "IQ": {
        "name": "Iraque",
        "continent": "AS"
    },
    "IR": {
        "name": "Irã",
        "continent": "AS"
    },
    "IS": {
        "name": "Islândia",
        "continent": "EU"
    },
    "IT": {
        "name": "Itália",
        "continent": "EU"
    },
    "JE": {
        "name": "Jersey",
        "continent": "EU"
    },
    "JM": {
        "name": "Jamaica",
        "continent": "NA"
    },
    "JO": {
        "name": "Jordânia",
        "continent": "AS"
    },
    "JP": {
        "name": "Japão",
        "continent": "AS"
    },
    "KE": {
        "name": "Quênia",
        "continent": "AF"
    },
    "KG": {
        "name": "Quirguistão",
        "continent": "AS"
    },
    "KH": {
        "name": "Camboja",
        "continent": "AS"
    },
    "KI": {
        "name": "Quiribati",
        "continent": "OC"
    },
    "KM": {
        "name": "Comores",
        "continent": "AF"
    },
    "KN": {
        "name": "São Cristóvão e Névis",
        "continent": "NA"
    },
    "KP": {
        "name": "Coreia do Norte",
        "continent": "AS"
    },
    "KR": {
        "name": "Coreia do Sul",
        "continent": "AS"
    },
    "KW": {
        "name": "Kuwait",
        "continent": "AS"
    },
    "KY": {
        "name": "Ilhas Cayman",
        "continent": "NA"
    },
    "KZ": {
        "name": "Cazaquistão",
        "continent": "AS"
    },
    "LA": {
        "name": "Laos",
        "continent": "AS"
    },
    "LB": {
        "name": "Líbano",
        "continent": "AS"
    },
    "LC": {
        "name": "Santa Lúcia",
        "continent": "NA"
    },
    "LI": {
        "name": "Liechtenstein",
        "continent": "EU"
    },
    "LK": {
        "name": "Sri Lanka",
        "continent": "AS"
    },
    "LR": {
        "name": "Libéria",
        "continent": "AF"
    },
    "LS": {
        "name": "Lesoto",
        "continent": "AF"
    },
    "LT": {
        "name": "Lituânia",
        "continent": "EU"
    },
    "LU": {
        "name": "Luxemburgo",
        "continent": "EU"
    },
    "LV": {
        "name": "Letônia",
        "continent": "EU"
    },
    "LY": {
        "name": "Líbia",
        "continent": "AF"
    },
    "MA": {
        "name": "Marrocos",
        "continent": "AF"
    },
    "MC": {
        "name": "Mônaco",
        "continent": "EU"
    },
    "MD": {
        "name": "Moldova",
        "continent": "EU"
    },
    "ME": {
        "name": "Montenegro",
        "continent": "EU"
    },
    "MF": {
        "name": "São Martinho",
        "continent": "NA"
    },
    "MG": {
        "name": "Madagascar",
        "continent": "AF"
    },
    "MH": {
        "name": "Ilhas Marshall",
        "continent": "OC"
    },
    "MK": {
        "name": "Macedônia do Norte",
        "continent": "EU"
    },
    "ML": {
        "name": "Mali",
        "continent": "AF"
    },
    "MM": {
        "name": "Mianmar (Birmânia)",
        "continent": "AS"
    },
    "MN": {
        "name": "Mongólia",
        "continent": "AS"
    },
    "MO": {
        "name": "Macau, RAE da China",
        "continent": "AS"
    },
    "MP": {
        "name": "Ilhas Marianas do Norte",
        "continent": "OC"
    },
    "MQ": {
        "name": "Martinica",
        "continent": "NA"
    },
    "MR": {
        "name": "Mauritânia",
        "continent": "AF"
    },
    "MS": {
        "name": "Montserrat",
        "continent": "NA"
    },
    "MT": {
        "name": "Malta",
        "continent": "EU"
    },
    "MU": {
        "name": "Maurício",
        "continent": "AF"
    },
    "MV": {
        "name": "Maldivas",
        "continent": "AS"
    },
    "MW": {
        "name": "Malaui",
        "continent": "AF"
    },
    "MX": {
        "name": "México",
        "continent": "NA"
    },
    "MY": {
        "name": "Malásia",
        "continent": "AS"
    },
    "MZ": {
        "name": "Moçambique",
        "continent": "AF"
    },
    "NA": {
        "name": "Namíbia",
        "continent": "AF"
    },
    "NC": {
        "name": "Nova Caledônia",
        "continent": "OC"
    },
    "NE": {
        "name": "Níger",
        "continent": "AF"
    },
    "NF": {
        "name": "Ilha Norfolk",
        "continent": "OC"
    },
    "NG": {
        "name": "Nigéria",
        "continent": "AF"
    },
    "NI": {
        "name": "Nicarágua",
        "continent": "NA"
    },
    "NL": {
        "name": "Países Baixos",
        "continent": "EU"
    },
    "NO": {
        "name": "Noruega",
        "continent": "EU"
    },
    "NP": {
        "name": "Nepal",
        "continent": "AS"
    },
    "NR": {
        "name": "Nauru",
        "continent": "OC"
    },
    "NU": {
        "name": "Niue",
        "continent": "OC"
    },
    "NZ": {
        "name": "Nova Zelândia",
        "continent": "OC"
    },
    "OM": {
        "name": "Omã",
        "continent": "AS"
    },
    "PA": {
        "name": "Panamá",
        "continent": "NA"
    },
    "PE": {
        "name": "Peru",
        "continent": "SA"
    },
    "PF": {
        "name": "Polinésia Francesa",
        "continent": "OC"
    },
    "PG": {
        "name": "Papua-Nova Guiné",
        "continent": "OC"
    },
    "PH": {
        "name": "Filipinas",
        "continent": "AS"
    },
    "PK": {
        "name": "Paquistão",
        "continent": "AS"
    },
    "PL": {
        "name": "Polônia",
        "continent": "EU"
    },
    "PM": {
        "name": "São Pedro e Miquelão",
        "continent": "NA"
    },
    "PN": {
        "name": "Ilhas Pitcairn",
        "continent": "OC"
    },
    "PR": {
        "name": "Porto Rico",
        "continent": "NA"
    },
    "PS": {
        "name": "Territórios palestinos",
        "continent": "AS"
    },
    "PT": {
        "name": "Portugal",
        "continent": "EU"
    },
    "PW": {
        "name": "Palau",
        "continent": "OC"
    },
    "PY": {
        "name": "Paraguai",
        "continent": "SA"
    },
    "QA": {
        "name": "Catar",
        "continent": "AS"
    },
    "RE": {
        "name": "Reunião",
        "continent": "AF"
    },
    "RO": {
        "name": "Romênia",
        "continent": "EU"
    },
    "RS": {
        "name": "Sérvia",
        "continent": "EU"
    },
    "RU": {
        "name": "Rússia",
        "continent": "EU"
    },
    "RW": {
        "name": "Ruanda",
        "continent": "AF"
    },
    "SA": {
        "name": "Arábia Saudita",
        "continent": "AS"
    },
    "SB": {
        "name": "Ilhas Salomão",
        "continent": "OC"
    },
    "SC": {
        "name": "Seicheles",
        "continent": "AF"
    },
    "SD": {
        "name": "Sudão",
        "continent": "AF"
    },
    "SE": {
        "name": "Suécia",
        "continent": "EU"
    },
    "SG": {
        "name": "Singapura",
        "continent": "AS"
    },
    "SH": {
        "name": "Santa Helena",
        "continent": "AF"
    },
    "SI": {
        "name": "Eslovênia",
        "continent": "EU"
    },
    "SJ": {
        "name": "Svalbard e Jan Mayen",
        "continent": "EU"
    },
    "SK": {
        "name": "Eslováquia",
        "continent": "EU"
    },
    "SL": {
        "name": "Serra Leoa",
        "continent": "AF"
    },
    "SM": {
        "name": "San Marino",
        "continent": "EU"
    },
    "SN": {
        "name": "Senegal",
        "continent": "AF"
    },
    "SO": {
        "name": "Somália",
        "continent": "AF"
    },
    "SR": {
        "name": "Suriname",
        "continent": "SA"
    },
    "SS": {
        "name": "Sudão do Sul",
        "continent": "AF"
    },
    "ST": {
        "name": "São Tomé e Príncipe",
        "continent": "AF"
    },
    "SV": {
        "name": "El Salvador",
        "continent": "NA"
    },
    "SX": {
        "name": "Sint Maarten",
        "continent": "NA"
    },
    "SY": {
        "name": "Síria",
        "continent": "AS"
    },
    "SZ": {
        "name": "Essuatíni",
        "continent": "AF"
    },
    "TC": {
        "name": "Ilhas Turcas e Caicos",
        "continent": "NA"
    },
    "TD": {
        "name": "Chade",
        "continent": "AF"
    },
    "TF": {
        "name": "Territórios Franceses do Sul",
        "continent": "AF"
    },
    "TG": {
        "name": "Togo",
        "continent": "AF"
    },
    "TH": {
        "name": "Tailândia",
        "continent": "AS"
    },
    "TJ": {
        "name": "Tadjiquistão",
        "continent": "AS"
    },
    "TK": {
        "name": "Tokelau",
        "continent": "OC"
    },
    "TL": {
        "name": "Timor-Leste",
        "continent": "AS"
    },
    "TM": {
        "name": "Turcomenistão",
        "continent": "AS"
    },
    "TN": {
        "name": "Tunísia",
        "continent": "AF"
    },
    "TO": {
        "name": "Tonga",
        "continent": "OC"
    },
    "TR": {
        "name": "Turquia",
        "continent": "AS"
    },
    "TT": {
        "name": "Trinidad e Tobago",
        "continent": "NA"
    },
    "TV": {
        "name": "Tuvalu",
        "continent": "OC"
    },
    "TW": {
        "name": "Taiwan",
        "continent": "NA"
    },
    "TZ": {
        "name": "Tanzânia",
        "continent": "AF"
    },
    "UA": {
        "name": "Ucrânia",
        "continent": "EU"
    },
    "UG": {
        "name": "Uganda",
        "continent": "AF"
    },
    "UM": {
        "name": "Ilhas Menores Distantes dos EUA",
        "continent": "OC"
    },
    "US": {
        "name": "Estados Unidos",
        "continent": "NA"
    },
    "UY": {
        "name": "Uruguai",
        "continent": "SA"
    },
    "UZ": {
        "name": "Uzbequistão",
        "continent": "AS"
    },
    "VA": {
        "name": "Cidade do Vaticano",
        "continent": "EU"
    },
    "VC": {
        "name": "São Vicente e Granadinas",
        "continent": "NA"
    },
    "VE": {
        "name": "Venezuela",
        "continent": "SA"
    },
    "VG": {
        "name": "Ilhas Virgens Britânicas",
        "continent": "NA"
    },
    "VI": {
        "name": "Ilhas Virgens Americanas",
        "continent": "NA"
    },
    "VN": {
        "name": "Vietnã",
        "continent": "AS"
    },
    "VU": {
        "name": "Vanuatu",
        "continent": "OC"
    },
    "WF": {
        "name": "Wallis e Futuna",
        "continent": "OC"
    },
    "WS": {
        "name": "Samoa",
        "continent": "OC"
    },
    "YE": {
        "name": "Iêmen",
        "continent": "AS"
    },
    "YT": {
        "name": "Mayotte",
        "continent": "AF"
    },
    "ZA": {
        "name": "África do Sul",
        "continent": "AF"
    },
    "ZM": {
        "name": "Zâmbia",
        "continent": "AF"
    },
    "ZW": {
        "name": "Zimbábue",
        "continent": "AF"
    }
}


CONTINENT_NAMES_EN: dict[str, str] = {
    "AF": "Africa",
    "AN": "Antarctica",
    "AS": "Asia",
    "EU": "Europe",
    "NA": "North America",
    "OC": "Oceania",
    "SA": "South America",
}

# English country names (ISO 3166-1 alpha-2) — default UI/report language
COUNTRIES_EN: dict[str, str] = {
    "AD": "Andorra",
    "AE": "United Arab Emirates",
    "AF": "Afghanistan",
    "AG": "Antigua & Barbuda",
    "AI": "Anguilla",
    "AL": "Albania",
    "AM": "Armenia",
    "AO": "Angola",
    "AQ": "Antarctica",
    "AR": "Argentina",
    "AS": "American Samoa",
    "AT": "Austria",
    "AU": "Australia",
    "AW": "Aruba",
    "AX": "Åland Islands",
    "AZ": "Azerbaijan",
    "BA": "Bosnia & Herzegovina",
    "BB": "Barbados",
    "BD": "Bangladesh",
    "BE": "Belgium",
    "BF": "Burkina Faso",
    "BG": "Bulgaria",
    "BH": "Bahrain",
    "BI": "Burundi",
    "BJ": "Benin",
    "BL": "St. Barthélemy",
    "BM": "Bermuda",
    "BN": "Brunei",
    "BO": "Bolivia",
    "BQ": "Caribbean Netherlands",
    "BR": "Brazil",
    "BS": "Bahamas",
    "BT": "Bhutan",
    "BV": "Bouvet Island",
    "BW": "Botswana",
    "BY": "Belarus",
    "BZ": "Belize",
    "CA": "Canada",
    "CC": "Cocos (Keeling) Islands",
    "CD": "Congo - Kinshasa",
    "CF": "Central African Republic",
    "CG": "Congo - Brazzaville",
    "CH": "Switzerland",
    "CI": "Côte d’Ivoire",
    "CK": "Cook Islands",
    "CL": "Chile",
    "CM": "Cameroon",
    "CN": "China",
    "CO": "Colombia",
    "CR": "Costa Rica",
    "CU": "Cuba",
    "CV": "Cape Verde",
    "CW": "Curaçao",
    "CX": "Christmas Island",
    "CY": "Cyprus",
    "CZ": "Czechia",
    "DE": "Germany",
    "DJ": "Djibouti",
    "DK": "Denmark",
    "DM": "Dominica",
    "DO": "Dominican Republic",
    "DZ": "Algeria",
    "EC": "Ecuador",
    "EE": "Estonia",
    "EG": "Egypt",
    "EH": "Western Sahara",
    "ER": "Eritrea",
    "ES": "Spain",
    "ET": "Ethiopia",
    "FI": "Finland",
    "FJ": "Fiji",
    "FK": "Falkland Islands",
    "FM": "Micronesia",
    "FO": "Faroe Islands",
    "FR": "France",
    "GA": "Gabon",
    "GB": "United Kingdom",
    "GD": "Grenada",
    "GE": "Georgia",
    "GF": "French Guiana",
    "GG": "Guernsey",
    "GH": "Ghana",
    "GI": "Gibraltar",
    "GL": "Greenland",
    "GM": "Gambia",
    "GN": "Guinea",
    "GP": "Guadeloupe",
    "GQ": "Equatorial Guinea",
    "GR": "Greece",
    "GS": "South Georgia & South Sandwich Islands",
    "GT": "Guatemala",
    "GU": "Guam",
    "GW": "Guinea-Bissau",
    "GY": "Guyana",
    "HK": "Hong Kong SAR China",
    "HM": "Heard Island & McDonald Islands",
    "HN": "Honduras",
    "HR": "Croatia",
    "HT": "Haiti",
    "HU": "Hungary",
    "ID": "Indonesia",
    "IE": "Ireland",
    "IL": "Israel",
    "IM": "Isle of Man",
    "IN": "India",
    "IO": "British Indian Ocean Territory",
    "IQ": "Iraq",
    "IR": "Iran",
    "IS": "Iceland",
    "IT": "Italy",
    "JE": "Jersey",
    "JM": "Jamaica",
    "JO": "Jordan",
    "JP": "Japan",
    "KE": "Kenya",
    "KG": "Kyrgyzstan",
    "KH": "Cambodia",
    "KI": "Kiribati",
    "KM": "Comoros",
    "KN": "St. Kitts & Nevis",
    "KP": "North Korea",
    "KR": "South Korea",
    "KW": "Kuwait",
    "KY": "Cayman Islands",
    "KZ": "Kazakhstan",
    "LA": "Laos",
    "LB": "Lebanon",
    "LC": "St. Lucia",
    "LI": "Liechtenstein",
    "LK": "Sri Lanka",
    "LR": "Liberia",
    "LS": "Lesotho",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "LV": "Latvia",
    "LY": "Libya",
    "MA": "Morocco",
    "MC": "Monaco",
    "MD": "Moldova",
    "ME": "Montenegro",
    "MF": "St. Martin",
    "MG": "Madagascar",
    "MH": "Marshall Islands",
    "MK": "North Macedonia",
    "ML": "Mali",
    "MM": "Myanmar (Burma)",
    "MN": "Mongolia",
    "MO": "Macao SAR China",
    "MP": "Northern Mariana Islands",
    "MQ": "Martinique",
    "MR": "Mauritania",
    "MS": "Montserrat",
    "MT": "Malta",
    "MU": "Mauritius",
    "MV": "Maldives",
    "MW": "Malawi",
    "MX": "Mexico",
    "MY": "Malaysia",
    "MZ": "Mozambique",
    "NA": "Namibia",
    "NC": "New Caledonia",
    "NE": "Niger",
    "NF": "Norfolk Island",
    "NG": "Nigeria",
    "NI": "Nicaragua",
    "NL": "Netherlands",
    "NO": "Norway",
    "NP": "Nepal",
    "NR": "Nauru",
    "NU": "Niue",
    "NZ": "New Zealand",
    "OM": "Oman",
    "PA": "Panama",
    "PE": "Peru",
    "PF": "French Polynesia",
    "PG": "Papua New Guinea",
    "PH": "Philippines",
    "PK": "Pakistan",
    "PL": "Poland",
    "PM": "St. Pierre & Miquelon",
    "PN": "Pitcairn Islands",
    "PR": "Puerto Rico",
    "PS": "Palestinian Territories",
    "PT": "Portugal",
    "PW": "Palau",
    "PY": "Paraguay",
    "QA": "Qatar",
    "RE": "Réunion",
    "RO": "Romania",
    "RS": "Serbia",
    "RU": "Russia",
    "RW": "Rwanda",
    "SA": "Saudi Arabia",
    "SB": "Solomon Islands",
    "SC": "Seychelles",
    "SD": "Sudan",
    "SE": "Sweden",
    "SG": "Singapore",
    "SH": "St. Helena, Ascension & Tristan da Cunha",
    "SI": "Slovenia",
    "SJ": "Svalbard & Jan Mayen",
    "SK": "Slovakia",
    "SL": "Sierra Leone",
    "SM": "San Marino",
    "SN": "Senegal",
    "SO": "Somalia",
    "SR": "Suriname",
    "SS": "South Sudan",
    "ST": "São Tomé & Príncipe",
    "SV": "El Salvador",
    "SX": "Sint Maarten",
    "SY": "Syria",
    "SZ": "Eswatini",
    "TC": "Turks & Caicos Islands",
    "TD": "Chad",
    "TF": "French Southern and Antarctic Lands",
    "TG": "Togo",
    "TH": "Thailand",
    "TJ": "Tajikistan",
    "TK": "Tokelau",
    "TL": "Timor-Leste",
    "TM": "Turkmenistan",
    "TN": "Tunisia",
    "TO": "Tonga",
    "TR": "Türkiye",
    "TT": "Trinidad & Tobago",
    "TV": "Tuvalu",
    "TW": "Taiwan",
    "TZ": "Tanzania",
    "UA": "Ukraine",
    "UG": "Uganda",
    "UM": "U.S. Outlying Islands",
    "US": "United States",
    "UY": "Uruguay",
    "UZ": "Uzbekistan",
    "VA": "Vatican City",
    "VC": "St. Vincent & Grenadines",
    "VE": "Venezuela",
    "VG": "British Virgin Islands",
    "VI": "U.S. Virgin Islands",
    "VN": "Vietnam",
    "VU": "Vanuatu",
    "WF": "Wallis & Futuna",
    "WS": "Samoa",
    "YE": "Yemen",
    "YT": "Mayotte",
    "ZA": "South Africa",
    "ZM": "Zambia",
    "ZW": "Zimbabwe",
}


def country_name(code: str | None, lang: str = "en") -> str:
    if not code:
        return ""
    up = str(code).strip().upper()
    if not up:
        return ""
    if str(lang or "en").lower().startswith("pt"):
        info = COUNTRIES.get(up)
        return info["name"] if info else up
    return COUNTRIES_EN.get(up) or (COUNTRIES.get(up) or {}).get("name") or up


def continent_name(code: str | None, lang: str = "en") -> str:
    if not code:
        return ""
    up = str(code).strip().upper()
    if str(lang or "en").lower().startswith("pt"):
        return CONTINENT_NAMES.get(up, up)
    return CONTINENT_NAMES_EN.get(up, CONTINENT_NAMES.get(up, up))


def continent_of(code: str | None) -> str | None:
    if not code:
        return None
    info = COUNTRIES.get(str(code).strip().upper())
    return info["continent"] if info else None


def normalize_text(value: Any) -> str:
    """Minúsculas, sem acentos, espaços colapsados — para comparar cidades com tolerância."""
    text = unicodedata.normalize("NFKD", str(value or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", text).strip().casefold()


def _resolve_region(raw: Any) -> str:
    if raw is None:
        raise ValueError("informe o continente (ex.: EU, SA, NA)")
    text = str(raw).strip()
    if not text:
        raise ValueError("informe o continente (ex.: EU, SA, NA)")
    up = text.upper()
    if up in CONTINENT_NAMES:
        return up
    norm = normalize_text(text)
    for code, name in CONTINENT_NAMES.items():
        if normalize_text(name) == norm or normalize_text(CONTINENT_NAMES_EN.get(code, "")) == norm:
            return code
    aliases = {"europe": "EU", "south america": "SA", "north america": "NA", "africa": "AF", "asia": "AS", "oceania": "OC", "antarctica": "AN"}
    if norm in aliases:
        return aliases[norm]
    raise ValueError(f"continente inválido: {raw!r} (use {', '.join(CONTINENT_NAMES)})")


def normalize_exit_pref(raw: Any) -> dict[str, Any] | None:
    """Valida e normaliza a preferência de saída. Retorna None para 'tudo'/qualquer saída.

    Formatos aceitos:
      None / {"mode": "all"}                         -> None
      {"mode": "countries", "countries": ["DE","FR"]} -> países (um ou vários)
      {"mode": "region", "region": "EU"}              -> continente (código ou nome)
      {"mode": "city", "city": "Berlin", "country": "DE"} -> cidade (país opcional)
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text or text.lower() in ("all", "tudo", "any", "qualquer"):
            return None
        raise ValueError("exit_pref deve ser um objeto {mode, ...}")
    if not isinstance(raw, dict):
        raise ValueError("exit_pref deve ser um objeto {mode, ...}")
    mode = str(raw.get("mode") or "").strip().lower()
    if mode in ("", "all", "tudo", "any", "qualquer"):
        # se vierem campos específicos sem mode, infere para facilitar integrações
        if raw.get("countries"):
            mode = "countries"
        elif raw.get("region"):
            mode = "region"
        elif raw.get("city"):
            mode = "city"
        else:
            return None
    if mode in ("country", "paises", "países", "countries"):
        vals = raw.get("countries")
        if vals is None:
            vals = raw.get("country")
        if isinstance(vals, str):
            vals = [vals]
        if not isinstance(vals, (list, tuple)):
            raise ValueError("countries deve ser uma lista de códigos ISO de 2 letras (ex.: [\"DE\",\"FR\"])")
        codes: list[str] = []
        for v in vals:
            code = str(v).strip().upper()
            if not code:
                continue
            if code not in COUNTRIES:
                raise ValueError(f"país inválido: {v!r} (use código ISO de 2 letras, ex.: BR, DE, US)")
            if code not in codes:
                codes.append(code)
        if not codes:
            raise ValueError("selecione ao menos um país")
        codes.sort(key=lambda c: normalize_text(country_name(c)))
        label = "Countries: " + ", ".join(country_name(c) for c in codes)
        return {"mode": "countries", "countries": codes, "label": label}
    if mode in ("region", "continent", "continente", "regiao", "região"):
        code = _resolve_region(raw.get("region") or raw.get("continent"))
        return {"mode": "region", "region": code, "label": f"Continent: {CONTINENT_NAMES_EN.get(code, CONTINENT_NAMES[code])}"}
    if mode in ("city", "cidade"):
        city = re.sub(r"\s+", " ", str(raw.get("city") or "")).strip()
        if not city:
            raise ValueError("informe a cidade (ex.: Berlim)")
        if len(city) > 80:
            raise ValueError("cidade muito longa (máx. 80 caracteres)")
        country = str(raw.get("country") or "").strip().upper() or None
        if country and country not in COUNTRIES:
            raise ValueError(f"país inválido para a cidade: {raw.get('country')!r}")
        label = f"City: {city}" + (f" ({country})" if country else "")
        pref: dict[str, Any] = {"mode": "city", "city": city, "label": label}
        if country:
            pref["country"] = country
        return pref
    raise ValueError("modo de saída inválido (use countries, region ou city)")


def pref_label(pref: dict[str, Any] | None) -> str:
    if not pref:
        return "Any exit (all)"
    return str(pref.get("label") or pref.get("mode") or "—")


def pref_summary(pref: dict[str, Any] | None) -> str:
    """Resumo curto para auditoria/relatório."""
    if not pref:
        return "all"
    mode = pref.get("mode")
    if mode == "countries":
        return "countries:" + ",".join(pref.get("countries") or [])
    if mode == "region":
        return "region:" + str(pref.get("region"))
    if mode == "city":
        return "city:" + normalize_text(pref.get("city")) + (("@" + pref["country"]) if pref.get("country") else "")
    return str(mode)


def _geo_matches_meta(pref: dict[str, Any], geo: dict[str, Any] | None) -> bool:
    if not isinstance(geo, dict):
        return False
    mode = pref.get("mode")
    if mode == "countries":
        return str(geo.get("country") or "").upper() in set(pref.get("countries") or [])
    if mode == "region":
        return str(geo.get("region") or "").upper() == str(pref.get("region") or "").upper()
    if mode == "city":
        if normalize_text(geo.get("city")) != normalize_text(pref.get("city")):
            return False
        if pref.get("country") and str(geo.get("country") or "").upper() != str(pref["country"]).upper():
            return False
        return True
    return True


def exit_pref_matches(pref: dict[str, Any] | None, geo: dict[str, Any] | None) -> bool:
    """True se ``geo`` (lookup GeoIP ou metadados de gateway/proxy) satisfaz a preferência."""
    if not pref:
        return True
    return _geo_matches_meta(pref, geo)


def geo_from_metadata(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    """Normaliza metadados de gateway/proxy ({country, city, region, label}) para comparação."""
    if not isinstance(meta, dict):
        return None
    country = str(meta.get("country") or "").strip().upper() or None
    if country and country not in COUNTRIES:
        raise ValueError(f"país inválido: {country!r} (use código ISO de 2 letras)")
    city = str(meta.get("city") or "").strip() or None
    region = str(meta.get("region") or "").strip().upper() or None
    if region:
        region = _resolve_region(region)
    elif country:
        region = continent_of(country)
    if not country and not city and not region:
        return None
    out: dict[str, Any] = {}
    if country:
        out["country"] = country
        out["country_name"] = country_name(country, "en")
        out["country_name_pt"] = country_name(country, "pt")
    if city:
        out["city"] = city
    if region:
        out["region"] = region
        out["region_name"] = CONTINENT_NAMES_EN.get(region, CONTINENT_NAMES[region])
        out["region_name_pt"] = CONTINENT_NAMES[region]
    if meta.get("label"):
        out["label"] = str(meta["label"]).strip()[:120]
    return out


def public_options(lang: str = "en") -> dict[str, Any]:
    """Catálogo para os seletores da interface (países ordenados por nome + continentes).

    ``lang``: "en" (padrão) ou "pt" para nomes em português.
    """
    pt = str(lang or "en").lower().startswith("pt")
    countries = []
    for code, info in COUNTRIES.items():
        name = info["name"] if pt else (COUNTRIES_EN.get(code) or info["name"])
        countries.append(
            {
                "code": code,
                "name": name,
                "continent": info["continent"],
                "continent_name": continent_name(info["continent"], "pt" if pt else "en"),
            }
        )
    countries.sort(key=lambda c: normalize_text(c["name"]))
    continents = [
        {"code": k, "name": (CONTINENT_NAMES[k] if pt else CONTINENT_NAMES_EN.get(k, v))}
        for k, v in CONTINENT_NAMES.items()
    ]
    return {"countries": countries, "continents": continents}
