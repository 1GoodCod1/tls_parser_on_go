// Package main — учебные заметки по JA3 (отпечаток TLS-клиента).
// Описано, как средства безопасности помечают клиентов по ClientHello; реальный
// разбор пакетов по сети здесь не делается. Ниже — строки ja3_text с проверкой MD5
// из открытых источников (README JA3 от Salesforce, блог CapSolver). Для точного
// совпадения со своей версией библиотеки перепроверьте на живом инструменте.
package main // пакет main — собирается в исполняемый файл

import ( // стандартная библиотека: хеш, вывод, преобразование строк
	"crypto/md5"   // MD5 — как в классическом JA3 (хеш канонической строки)
	"encoding/hex" // перевод байт хеша в шестнадцатеричную строку для печати
	"fmt"          // форматированный вывод в консоль
	"strconv"      // FormatUint — числа в десятичные строки для JA3
	"strings"      // Join — склеить части с дефисами и запятыми
)

/*
	============================================================================
	JA3 — как по «форме» ClientHello отличают TLS-клиентов
	============================================================================

	Что такое JA3?
	- При старте TLS клиент шлёт ClientHello: версия, наборы шифров, расширения,
	  поддерживаемые группы (эллиптические кривые), форматы точек EC и т.д.
	- Разные программы (Chrome, curl, Python requests, вредоносы) шлют немного
	  разные ClientHello — зависит от библиотеки и версии.

	Зачем отпечаток?
	- Сенсоры сети (IDS/IPS, Zeek, облачные WAF) пассивно снимают ClientHello.
	- Из полей собирают каноническую строку, хешируют — получается короткая метка,
	  JA3-отпечаток. Один и тот же инструмент → часто один и тот же JA3.

	Зачем нужен JA3 на практике (задачи):
	- Мониторинг и защита: по одному ClientHello оценить тип клиента (браузер, curl,
	  конкретная библиотека), не расшифровывая HTTPS.
	- Охота за угрозами: совпадение с известными «плохими» JA3 в списках IOC.
	- Антибот / антифрод: заявлен User-Agent «браузер», а TLS как у скрипта — сигнал
	  об автоматизации или подмене.
	- Инциденты и отладка: понять, какое приложение или стек шлёт трафик на API.
	- Важно: JA3 — не удостоверение личности; отпечаток можно имитировать (uTLS,
	  curl-impersonate). У современных браузеров порядок расширений может меняться,
	  поэтому смотрят и другие схемы (например JA4).

	Как строится JA3 (в общих чертах):
	1) Разобрать TLS ClientHello.
	2) Взять пять упорядоченных списков целых чисел (десятичных):
	   - версия TLS (как в записи, напр. 771 для 0x0303)
	   - наборы шифров (cipher suites)
	   - типы расширений
	   - поддерживаемые группы / named groups (кривые)
	   - форматы точек EC
	   Внутри списка числа соединяют дефисом (-), пять полей — запятой (,),
	   напр. 771,4865-4866,0-5-10,...,29-23,0
	3) В классическом JA3 значения GREASE отбрасываются, чтобы клиенты с GREASE
	   давали устойчивый отпечаток (см. спецификацию JA3 / README Salesforce).
	4) От строки считают MD5, записывают 32 шестнадцатеричных символа в нижнем
	   регистре — это и есть JA3.

	Связанные понятия:
	- JA3S: то же для ответа сервера ServerHello (меньше полей).
	- JA4 (новее): семейство FoxIO JA4; это не то же самое, что JA3.

	Ограничения:
	- Одному JA3 может соответствовать много версий одного семейства браузеров.
	- ClientHello могут рандомизировать; в статьях иногда путают ja3_text, но
	  оставляют старый хеш — всегда проверяйте MD5(ja3_text) сами.

	(Сводка) Итог: JA3 помогает узнавать реализацию TLS-клиента по форме рукопожатия
	для защиты, охоты за угрозами и расследований — вместе с другими сигналами, не
	как единственное доказательство.

	============================================================================
*/

// RealWorldExample — одна учебная запись: либо полная пара ja3_text + MD5, либо только хеш IOC.
type RealWorldExample struct {
	Name    string // краткое название примера (для вывода)
	Source  string // откуда взяты данные (README, блог)
	JA3Text string // каноническая строка до хеша; пусто если в источнике только MD5
	WantMD5 string // ожидаемый JA3 — MD5(ja3_text) в hex, 32 символа
}

// realExamples — таблица примеров; в main() для непустого JA3Text сверяется MD5.
var realExamples = []RealWorldExample{
	{ // пример A из официального README JA3 (Salesforce)
		Name:    "Salesforce README — sample ClientHello A",                               // заголовок для консоли
		Source:  "github.com/salesforce/ja3 README — “How it works” example string → MD5", // ссылка на источник
		JA3Text: "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0",   // строка из README → проверка MD5 ниже
		WantMD5: "ada70206e40642a3e4461f35503241d5",                                       // ожидаемый отпечаток из README
	},
	{ // пример B: пустой список расширений (три запятой подряд в середине строки)
		Name:    "Salesforce README — sample ClientHello B (empty extension field)", // заголовок
		Source:  "github.com/salesforce/ja3 README — empty extensions list",         // источник
		JA3Text: "769,4-5-10-9-100-98-3-6-19-18-99,,,",                              // JA3 с пустым полем extensions
		WantMD5: "de350869b8c85de67a350c8d186f11e6",                                 // MD5 из README
	},
	{ // снимок Python urllib3 / requests с tls.browserleaks.com (версии могут отличаться)
		Name:    "Python requests / urllib3 (example snapshot)",                                                                                                                                                                                                                                               // заголовок
		Source:  "CapSolver blog — tls.browserleaks.com/json with python-requests/2.32.x",                                                                                                                                                                                                                     // источник
		JA3Text: "771,4866-4867-4865-49196-49200-49195-49199-52393-52392-159-158-52394-49327-49325-49326-49324-49188-49192-49187-49191-49162-49172-49161-49171-49315-49311-49314-49310-107-103-57-51-157-156-49313-49309-49312-49308-61-60-53-47-255,0-11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24,0-1-2", // длинная каноническая строка ClientHello
		WantMD5: "8d9f7747675e24454cd9b7ed35c58707",                                                                                                                                                                                                                                                           // хеш из публикации
	},
	{ // curl_cffi с impersonate Chrome 124 — TLS как у браузера
		Name:    "curl_cffi impersonate Chrome 124 (browser-like TLS)",                                                                                                      // заголовок
		Source:  "CapSolver blog — curl_cffi impersonate=\"chrome124\" vs tls.browserleaks.com/json",                                                                        // источник
		JA3Text: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,16-10-27-18-5-51-23-17513-45-35-43-13-65281-0-11-65037,25497-29-23-24,0", // JA3 для имитации Chrome 124
		WantMD5: "c97c8dac4ca1de968fe230de54f3e0f3",                                                                                                                         // ожидаемый MD5
	},
	{ // клиент Tor: в README дан только хеш, без ja3_text
		Name:    "Standard Tor client (hash-only IOC in Salesforce README)",                                                 // заголовок
		Source:  "github.com/salesforce/ja3 README — lists JA3 only; ja3_text not in README (use Zeek/pcap for your build)", // пояснение
		JA3Text: "",                                                                                                         // строка неизвестна из README — проверка MD5 пропускается
		WantMD5: "e7d705a3286e19ea42f587b344ee6865",                                                                         // известный IOC из README
	},
}

// buildJA3InputString собирает строку в формате JA3 из пяти срезов (учебная сборка).
// Дефисы внутри поля, запятые между пятью полями — как в спецификации JA3.
func buildJA3InputString(
	tlsVersion uint16, // поле 1: версия TLS (число в записи ClientHello)
	ciphers []uint16, // поле 2: список идентификаторов cipher suites по порядку
	extensions []uint16, // поле 3: типы расширений TLS по порядку
	supportedGroups []uint16, // поле 4: named groups / эллиптические кривые
	ecPointFormats []uint8, // поле 5: форматы точек EC
) string {
	// Локальная функция: превратить срез чисел в строку с дефисами (одно поле JA3).
	joinHyphen := func(nums []uint64) string {
		parts := make([]string, len(nums)) // срез строк той же длины, что и числа
		for i, n := range nums {           // обход всех элементов
			parts[i] = strconv.FormatUint(n, 10) // десятичная запись без ведущих нулей
		}
		return strings.Join(parts, "-") // склеить через дефис — как в JA3
	}

	c := make([]uint64, len(ciphers)) // буфер под cipher suites в uint64 для FormatUint
	for i, v := range ciphers {       // копируем uint16 → uint64
		c[i] = uint64(v) // приведение типа
	}
	e := make([]uint64, len(extensions)) // то же для расширений
	for i, v := range extensions {
		e[i] = uint64(v)
	}
	sg := make([]uint64, len(supportedGroups)) // то же для групп (кривых)
	for i, v := range supportedGroups {
		sg[i] = uint64(v)
	}
	ecf := make([]uint64, len(ecPointFormats)) // то же для форматов точек
	for i, v := range ecPointFormats {
		ecf[i] = uint64(v)
	}

	// Пять полей через запятую: версия, шифры, расширения, группы, форматы точек.
	return strings.Join([]string{
		strconv.FormatUint(uint64(tlsVersion), 10), // первая часть — только версия
		joinHyphen(c),   // второе поле — cipher suites через "-"
		joinHyphen(e),   // третье — extensions
		joinHyphen(sg),  // четвёртое — supported groups
		joinHyphen(ecf), // пятое — ec point formats
	}, ",") // поля разделяются запятой
}

// ja3Fingerprint считает MD5 от канонической строки и возвращает hex (32 символа).
func ja3Fingerprint(ja3Input string) string {
	sum := md5.Sum([]byte(ja3Input))  // MD5 возвращает [16]byte
	return hex.EncodeToString(sum[:]) // срез [:] даёт []byte для EncodeToString
}

func main() {
	fmt.Println("=== Real-world JA3 examples (MD5 checked when ja3_text is present) ===") // заголовок блока примеров
	fmt.Println()                                                                         // пустая строка для читаемости
	for _, ex := range realExamples {                                                     // перебор всех записей таблицы
		if ex.JA3Text == "" { // если строки нет — только печать известного IOC
			fmt.Printf("[IOC] %s\n", ex.Name)                   // тип: индикатор без полной строки
			fmt.Printf("  Source: %s\n", ex.Source)             // источник
			fmt.Printf("  Known JA3 (MD5): %s\n\n", ex.WantMD5) // известный хеш
			continue                                            // следующая запись
		}
		got := ja3Fingerprint(ex.JA3Text) // посчитать MD5 от ja3_text в этой программе
		ok := got == ex.WantMD5           // совпадает ли с ожидаемым
		status := "OK"                    // метка по умолчанию
		if !ok {                          // если хеши разошлись
			status = "MISMATCH" // показать несоответствие
		}
		fmt.Printf("[%s] %s\n", status, ex.Name)     // статус и название примера
		fmt.Printf("  Source: %s\n", ex.Source)      // откуда данные
		fmt.Printf("  ja3 (MD5): %s\n", ex.WantMD5)  // ожидаемый JA3
		fmt.Printf("  ja3_text: %s\n\n", ex.JA3Text) // полная каноническая строка
		if !ok {                                     // при ошибке дополнительно
			fmt.Printf("  computed: %s (expected %s)\n\n", got, ex.WantMD5) // фактический vs ожидаемый
		}
	}

	// Проверка: те же числа, что в примере A README, собираются в ту же строку.
	sf := buildJA3InputString(769, // версия TLS из примера README
		[]uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4}, // cipher suites
		[]uint16{0, 10, 11},  // расширения
		[]uint16{23, 24, 25}, // кривые
		[]uint8{0},           // форматы точек (один байт 0)
	)
	fmt.Println("=== buildJA3InputString vs Salesforce example A ===") // заголовок второго блока
	fmt.Println("  rebuilt:", sf)                                      // собранная строка
	fmt.Println("  MD5:    ", ja3Fingerprint(sf))                      // её MD5 — должен совпасть с примером A
}
