/** Which country a timezone is in, from the zone.tab of the public-domain timezone database. */
const TABLE = "AD:Europe/Andorra;AE:Asia/Dubai;AF:Asia/Kabul;AG:America/Antigua;AI:America/Anguilla;AL:Europe/Tirane;AM:Asia/Yerevan;AO:Africa/Luanda;AQ:Antarctica/McMurdo,Antarctica/Casey,Antarctica/Davis,Antarctica/DumontDUrville,Antarctica/Mawson,Antarctica/Palmer,Antarctica/Rothera,Antarctica/Syowa,Antarctica/Troll,Antarctica/Vostok;AR:America/Argentina/Buenos_Aires,America/Argentina/Cordoba,America/Argentina/Salta,America/Argentina/Jujuy,America/Argentina/Tucuman,America/Argentina/Catamarca,America/Argentina/La_Rioja,America/Argentina/San_Juan,America/Argentina/Mendoza,America/Argentina/San_Luis,America/Argentina/Rio_Gallegos,America/Argentina/Ushuaia;AS:Pacific/Pago_Pago;AT:Europe/Vienna;AU:Australia/Lord_Howe,Antarctica/Macquarie,Australia/Hobart,Australia/Melbourne,Australia/Sydney,Australia/Broken_Hill,Australia/Brisbane,Australia/Lindeman,Australia/Adelaide,Australia/Darwin,Australia/Perth,Australia/Eucla;AW:America/Aruba;AX:Europe/Mariehamn;AZ:Asia/Baku;BA:Europe/Sarajevo;BB:America/Barbados;BD:Asia/Dhaka;BE:Europe/Brussels;BF:Africa/Ouagadougou;BG:Europe/Sofia;BH:Asia/Bahrain;BI:Africa/Bujumbura;BJ:Africa/Porto-Novo;BL:America/St_Barthelemy;BM:Atlantic/Bermuda;BN:Asia/Brunei;BO:America/La_Paz;BQ:America/Kralendijk;BR:America/Noronha,America/Belem,America/Fortaleza,America/Recife,America/Araguaina,America/Maceio,America/Bahia,America/Sao_Paulo,America/Campo_Grande,America/Cuiaba,America/Santarem,America/Porto_Velho,America/Boa_Vista,America/Manaus,America/Eirunepe,America/Rio_Branco;BS:America/Nassau;BT:Asia/Thimphu;BW:Africa/Gaborone;BY:Europe/Minsk;BZ:America/Belize;CA:America/St_Johns,America/Halifax,America/Glace_Bay,America/Moncton,America/Goose_Bay,America/Blanc-Sablon,America/Toronto,America/Iqaluit,America/Atikokan,America/Winnipeg,America/Resolute,America/Rankin_Inlet,America/Regina,America/Swift_Current,America/Edmonton,America/Cambridge_Bay,America/Inuvik,America/Vancouver,America/Creston,America/Dawson_Creek,America/Fort_Nelson,America/Whitehorse,America/Dawson;CC:Indian/Cocos;CD:Africa/Kinshasa,Africa/Lubumbashi;CF:Africa/Bangui;CG:Africa/Brazzaville;CH:Europe/Zurich;CI:Africa/Abidjan;CK:Pacific/Rarotonga;CL:America/Santiago,America/Coyhaique,America/Punta_Arenas,Pacific/Easter;CM:Africa/Douala;CN:Asia/Shanghai,Asia/Urumqi;CO:America/Bogota;CR:America/Costa_Rica;CU:America/Havana;CV:Atlantic/Cape_Verde;CW:America/Curacao;CX:Indian/Christmas;CY:Asia/Nicosia,Asia/Famagusta;CZ:Europe/Prague;DE:Europe/Berlin,Europe/Busingen;DJ:Africa/Djibouti;DK:Europe/Copenhagen;DM:America/Dominica;DO:America/Santo_Domingo;DZ:Africa/Algiers;EC:America/Guayaquil,Pacific/Galapagos;EE:Europe/Tallinn;EG:Africa/Cairo;EH:Africa/El_Aaiun;ER:Africa/Asmara;ES:Europe/Madrid,Africa/Ceuta,Atlantic/Canary;ET:Africa/Addis_Ababa;FI:Europe/Helsinki;FJ:Pacific/Fiji;FK:Atlantic/Stanley;FM:Pacific/Chuuk,Pacific/Pohnpei,Pacific/Kosrae;FO:Atlantic/Faroe;FR:Europe/Paris;GA:Africa/Libreville;GB:Europe/London;GD:America/Grenada;GE:Asia/Tbilisi;GF:America/Cayenne;GG:Europe/Guernsey;GH:Africa/Accra;GI:Europe/Gibraltar;GL:America/Nuuk,America/Danmarkshavn,America/Scoresbysund,America/Thule;GM:Africa/Banjul;GN:Africa/Conakry;GP:America/Guadeloupe;GQ:Africa/Malabo;GR:Europe/Athens;GS:Atlantic/South_Georgia;GT:America/Guatemala;GU:Pacific/Guam;GW:Africa/Bissau;GY:America/Guyana;HK:Asia/Hong_Kong;HN:America/Tegucigalpa;HR:Europe/Zagreb;HT:America/Port-au-Prince;HU:Europe/Budapest;ID:Asia/Jakarta,Asia/Pontianak,Asia/Makassar,Asia/Jayapura;IE:Europe/Dublin;IL:Asia/Jerusalem;IM:Europe/Isle_of_Man;IN:Asia/Kolkata;IO:Indian/Chagos;IQ:Asia/Baghdad;IR:Asia/Tehran;IS:Atlantic/Reykjavik;IT:Europe/Rome;JE:Europe/Jersey;JM:America/Jamaica;JO:Asia/Amman;JP:Asia/Tokyo;KE:Africa/Nairobi;KG:Asia/Bishkek;KH:Asia/Phnom_Penh;KI:Pacific/Tarawa,Pacific/Kanton,Pacific/Kiritimati;KM:Indian/Comoro;KN:America/St_Kitts;KP:Asia/Pyongyang;KR:Asia/Seoul;KW:Asia/Kuwait;KY:America/Cayman;KZ:Asia/Almaty,Asia/Qyzylorda,Asia/Qostanay,Asia/Aqtobe,Asia/Aqtau,Asia/Atyrau,Asia/Oral;LA:Asia/Vientiane;LB:Asia/Beirut;LC:America/St_Lucia;LI:Europe/Vaduz;LK:Asia/Colombo;LR:Africa/Monrovia;LS:Africa/Maseru;LT:Europe/Vilnius;LU:Europe/Luxembourg;LV:Europe/Riga;LY:Africa/Tripoli;MA:Africa/Casablanca;MC:Europe/Monaco;MD:Europe/Chisinau;ME:Europe/Podgorica;MF:America/Marigot;MG:Indian/Antananarivo;MH:Pacific/Majuro,Pacific/Kwajalein;MK:Europe/Skopje;ML:Africa/Bamako;MM:Asia/Yangon;MN:Asia/Ulaanbaatar,Asia/Hovd;MO:Asia/Macau;MP:Pacific/Saipan;MQ:America/Martinique;MR:Africa/Nouakchott;MS:America/Montserrat;MT:Europe/Malta;MU:Indian/Mauritius;MV:Indian/Maldives;MW:Africa/Blantyre;MX:America/Mexico_City,America/Cancun,America/Merida,America/Monterrey,America/Matamoros,America/Chihuahua,America/Ciudad_Juarez,America/Ojinaga,America/Mazatlan,America/Bahia_Banderas,America/Hermosillo,America/Tijuana;MY:Asia/Kuala_Lumpur,Asia/Kuching;MZ:Africa/Maputo;NA:Africa/Windhoek;NC:Pacific/Noumea;NE:Africa/Niamey;NF:Pacific/Norfolk;NG:Africa/Lagos;NI:America/Managua;NL:Europe/Amsterdam;NO:Europe/Oslo;NP:Asia/Kathmandu;NR:Pacific/Nauru;NU:Pacific/Niue;NZ:Pacific/Auckland,Pacific/Chatham;OM:Asia/Muscat;PA:America/Panama;PE:America/Lima;PF:Pacific/Tahiti,Pacific/Marquesas,Pacific/Gambier;PG:Pacific/Port_Moresby,Pacific/Bougainville;PH:Asia/Manila;PK:Asia/Karachi;PL:Europe/Warsaw;PM:America/Miquelon;PN:Pacific/Pitcairn;PR:America/Puerto_Rico;PS:Asia/Gaza,Asia/Hebron;PT:Europe/Lisbon,Atlantic/Madeira,Atlantic/Azores;PW:Pacific/Palau;PY:America/Asuncion;QA:Asia/Qatar;RE:Indian/Reunion;RO:Europe/Bucharest;RS:Europe/Belgrade;RU:Europe/Kaliningrad,Europe/Moscow,Europe/Kirov,Europe/Volgograd,Europe/Astrakhan,Europe/Saratov,Europe/Ulyanovsk,Europe/Samara,Asia/Yekaterinburg,Asia/Omsk,Asia/Novosibirsk,Asia/Barnaul,Asia/Tomsk,Asia/Novokuznetsk,Asia/Krasnoyarsk,Asia/Irkutsk,Asia/Chita,Asia/Yakutsk,Asia/Khandyga,Asia/Vladivostok,Asia/Ust-Nera,Asia/Magadan,Asia/Sakhalin,Asia/Srednekolymsk,Asia/Kamchatka,Asia/Anadyr;UA:Europe/Simferopol,Europe/Kyiv;RW:Africa/Kigali;SA:Asia/Riyadh;SB:Pacific/Guadalcanal;SC:Indian/Mahe;SD:Africa/Khartoum;SE:Europe/Stockholm;SG:Asia/Singapore;SH:Atlantic/St_Helena;SI:Europe/Ljubljana;SJ:Arctic/Longyearbyen;SK:Europe/Bratislava;SL:Africa/Freetown;SM:Europe/San_Marino;SN:Africa/Dakar;SO:Africa/Mogadishu;SR:America/Paramaribo;SS:Africa/Juba;ST:Africa/Sao_Tome;SV:America/El_Salvador;SX:America/Lower_Princes;SY:Asia/Damascus;SZ:Africa/Mbabane;TC:America/Grand_Turk;TD:Africa/Ndjamena;TF:Indian/Kerguelen;TG:Africa/Lome;TH:Asia/Bangkok;TJ:Asia/Dushanbe;TK:Pacific/Fakaofo;TL:Asia/Dili;TM:Asia/Ashgabat;TN:Africa/Tunis;TO:Pacific/Tongatapu;TR:Europe/Istanbul;TT:America/Port_of_Spain;TV:Pacific/Funafuti;TW:Asia/Taipei;TZ:Africa/Dar_es_Salaam;UG:Africa/Kampala;UM:Pacific/Midway,Pacific/Wake;US:America/New_York,America/Detroit,America/Kentucky/Louisville,America/Kentucky/Monticello,America/Indiana/Indianapolis,America/Indiana/Vincennes,America/Indiana/Winamac,America/Indiana/Marengo,America/Indiana/Petersburg,America/Indiana/Vevay,America/Chicago,America/Indiana/Tell_City,America/Indiana/Knox,America/Menominee,America/North_Dakota/Center,America/North_Dakota/New_Salem,America/North_Dakota/Beulah,America/Denver,America/Boise,America/Phoenix,America/Los_Angeles,America/Anchorage,America/Juneau,America/Sitka,America/Metlakatla,America/Yakutat,America/Nome,America/Adak,Pacific/Honolulu;UY:America/Montevideo;UZ:Asia/Samarkand,Asia/Tashkent;VA:Europe/Vatican;VC:America/St_Vincent;VE:America/Caracas;VG:America/Tortola;VI:America/St_Thomas;VN:Asia/Ho_Chi_Minh;VU:Pacific/Efate;WF:Pacific/Wallis;WS:Pacific/Apia;YE:Asia/Aden;YT:Indian/Mayotte;ZA:Africa/Johannesburg;ZM:Africa/Lusaka;ZW:Africa/Harare";

/** Cities people look for that have no timezone of their own, and names in Korean. */
const ALSO: Record<string, string> = {
  "Asia/Seoul": "한국 남한 서울 부산 인천 대구 busan incheon kst", "Asia/Tokyo": "도쿄 동경 오사카 교토 osaka kyoto jst",
  "Asia/Shanghai": "상하이 상해 베이징 북경 선전 광저우 beijing shenzhen guangzhou", "Asia/Hong_Kong": "홍콩 hkt", "Asia/Taipei": "타이베이 타이페이",
  "Asia/Singapore": "싱가포르 sgt", "Asia/Bangkok": "방콕 하노이 hanoi", "Asia/Ho_Chi_Minh": "호찌민 호치민 사이공 saigon hanoi 하노이", "Asia/Saigon": "호찌민 호치민 사이공 ho chi minh hanoi 하노이",
  "Asia/Jakarta": "자카르타", "Asia/Manila": "마닐라", "Asia/Kuala_Lumpur": "쿠알라룸푸르",
  "Asia/Kolkata": "콜카타 뭄바이 델리 벵갈루루 mumbai delhi bangalore bengaluru chennai ist", "Asia/Calcutta": "콜카타 뭄바이 델리 벵갈루루 kolkata mumbai delhi bangalore bengaluru chennai ist",
  "Asia/Dubai": "두바이 아부다비 abu dhabi", "Asia/Riyadh": "리야드", "Asia/Jerusalem": "예루살렘 텔아비브 tel aviv",
  "Europe/London": "런던 gmt bst", "Europe/Paris": "파리 cet", "Europe/Berlin": "베를린 뮌헨 프랑크푸르트 munich frankfurt cet", "Europe/Madrid": "마드리드 바르셀로나 barcelona cet",
  "Europe/Rome": "로마 밀라노 milan cet", "Europe/Amsterdam": "암스테르담 cet", "Europe/Zurich": "취리히 제네바 geneva cet", "Europe/Stockholm": "스톡홀름", "Europe/Moscow": "모스크바", "Europe/Istanbul": "이스탄불",
  "America/New_York": "뉴욕 워싱턴 보스턴 애틀랜타 마이애미 washington boston atlanta miami est edt eastern", "America/Chicago": "시카고 댈러스 휴스턴 오스틴 dallas houston austin cst cdt central",
  "America/Denver": "덴버 솔트레이크시티 salt lake city mst mdt mountain", "America/Phoenix": "피닉스 arizona",
  "America/Los_Angeles": "로스앤젤레스 엘에이 샌프란시스코 시애틀 산호세 san francisco seattle san jose silicon valley la pst pdt pacific",
  "America/Toronto": "토론토 몬트리올 montreal", "America/Vancouver": "밴쿠버", "America/Sao_Paulo": "상파울루", "America/Mexico_City": "멕시코시티",
  "Australia/Sydney": "시드니 캔버라 canberra", "Australia/Melbourne": "멜버른", "Pacific/Auckland": "오클랜드", "Pacific/Honolulu": "호놀룰루 하와이 hawaii",
  "Africa/Cairo": "카이로", "Africa/Johannesburg": "요하네스버그", UTC: "gmt zulu universal 협정 세계시 세계표준시",
};

export type Zone = { id: string; place: string; offset: string };
type Entry = Zone & { city: string; words: string };

const plain = (text: string) => text.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").normalize("NFC").toLowerCase().replaceAll("_", " ").trim();

function name(kind: "en" | "ko") {
  try {
    const names = new Intl.DisplayNames(kind, { type: "region" });
    return (code: string) => names.of(code) ?? "";
  } catch {
    return () => "";
  }
}

export function offset(zone: string) {
  try {
    const parts = new Intl.DateTimeFormat("en-US", { timeZone: zone, timeZoneName: "longOffset" }).formatToParts(new Date());
    return parts.find((part) => part.type === "timeZoneName")?.value ?? "";
  } catch {
    return "";
  }
}

/** "GMT+09:00" the ways people type it. */
function hours(zone: string) {
  const text = offset(zone), short = text.replace(/([+-])0/, "$1").replace(":00", "");
  return [text, short, short.replace("GMT", "UTC")].join(" ");
}

let entries: Entry[] | null = null;
/** Every timezone the browser knows, with the names people use for it. Made once, when somebody first looks for one. */
function all(): Entry[] {
  if (entries) return entries;
  const countries = new Map<string, string[]>();
  for (const line of TABLE.split(";")) {
    const [code = "", zones = ""] = line.split(":");
    for (const zone of zones.split(",")) countries.set(zone, [...(countries.get(zone) ?? []), code]);
  }
  let known: string[] = [];
  try { known = Intl.supportedValuesOf("timeZone"); } catch { /* the table alone serves */ }
  // The browser and the database may spell one zone in two ways. Both are found; the browser's is the one kept.
  const ids = new Set(["UTC", ...(known.length ? known : countries.keys())]);
  const spelled = new Map<string, string[]>();
  for (const zone of countries.keys()) {
    if (ids.has(zone)) continue;
    try {
      const own = new Intl.DateTimeFormat("en", { timeZone: zone }).resolvedOptions().timeZone;
      spelled.set(own, [...(spelled.get(own) ?? []), zone]);
    } catch { /* not known to this browser */ }
  }
  const english = name("en"), korean = name("ko");
  entries = [...ids].map((id) => {
    const twins = spelled.get(id) ?? [];
    const codes = [...new Set([id, ...twins].flatMap((zone) => countries.get(zone) ?? []))];
    const city = plain(id.split("/").pop() ?? id);
    const words = [id, city, ...twins, ...codes.flatMap((code) => [english(code), korean(code)]), ALSO[id] ?? "", ...twins.map((zone) => ALSO[zone] ?? "")];
    return { id, city, place: codes.map(english).filter(Boolean).slice(0, 2).join(", "), offset: offset(id), words: plain(words.join(" ") + " " + hours(id)) };
  }).sort((a, b) => a.id.localeCompare(b.id));
  return entries;
}

/** Every word that was typed has to be there; a city or an ID that starts with it comes first. */
export function search(typed: string): Zone[] {
  const asked = plain(typed);
  if (!asked) return all();
  const words = asked.split(/\s+/);
  const rank = (zone: Entry) => ([plain(zone.id), zone.city, plain(zone.place)].includes(asked) ? 0 : zone.city.startsWith(asked) ? 1 : (" " + zone.words).includes(" " + asked) ? 2 : 3);
  return all().filter((zone) => words.every((word) => zone.words.includes(word)))
    .map((zone) => ({ zone, rank: rank(zone) })).sort((a, b) => a.rank - b.rank).map(({ zone }) => zone);
}

export function describe(id: string): Zone & { time: string } {
  const zone = all().find((entry) => entry.id === id);
  let time = "";
  try {
    time = "now " + new Intl.DateTimeFormat("en-GB", { timeZone: id, hour: "2-digit", minute: "2-digit", weekday: "short", day: "numeric", month: "short", hourCycle: "h23" }).format(new Date());
  } catch { /* a zone this browser does not know */ }
  return { id, place: zone?.place ?? "", offset: offset(id), time };
}
