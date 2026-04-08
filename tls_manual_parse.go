// Package main — учебный разбор TLS «вручную»: запись (record) → handshake → ClientHello.
// Показан только пассивный разбор байтов по RFC 5246 (TLS 1.2) / 8446 (TLS 1.3 уровень записи).
// Это не полноценный стек TLS: нет криптографии, проверки MAC, лишь структура полей.
package main // исполняемая программа-конспект

import ( // только стандартная библиотека
	"encoding/hex" // печать среза байт в hex для отладки
	"errors"       // явные ошибки при коротком буфере или неверном типе
	"fmt"          // вывод в консоль
)

/*
	============================================================================
	Парсинг TLS вручную — уровни и порядок байт (big-endian)
	============================================================================

	1) Запись TLS (TLSPlaintext / record layer), первые 5 байт:
	   - byte 0: тип содержимого (ContentType). Для рукопожатия: 22 = 0x16 (handshake).
	   - bytes 1–2: «legacy version» записи (часто 0x0301 = TLS 1.0 на уровне записи).
	   - bytes 3–4: длина фрагмента payload в байтах (uint16 BE). Дальше идёт ровно столько байт.

	2) Внутри payload — сообщение handshake:
	   - byte 0: тип handshake (HandshakeType). ClientHello = 1 (0x01).
	   - bytes 1–3: длина тела сообщения (uint24 BE) — длина ClientHello без этих 4 байт заголовка.

	3) Тело ClientHello (после 4 байт handshake-заголовка):
	   - bytes 0–1: ClientHello.client_version (например 0x0303 = TLS 1.2).
	   - bytes 2–33: Random (32 байта).
	   - byte 34: длина Session ID (0–32), затем session_id.
	   - далее Cipher suites: uint16 длина в байтах, затем пары байт (каждый suite — 2 байта).
	   - Compression methods: uint8 длина, затем по одному байту на метод (часто один байт 0).
	   - Extensions: uint16 длина, затем блок расширений (каждое: uint16 тип, uint16 длина, данные).

	Зачем это нужно (практика):
	- Понимать, откуда в PCAP берутся поля для JA3/JA4 (срезы cipher/extension/curve).
	- Резать бинарный поток без OpenSSL: отладка, обучение, собственные парсеры.
	- IDS/снифферы: извлечь SNI из расширения, версию, списки шифров для политики.
	Реальные клиенты шлют длинные списки и много расширений — здесь намеренно минимум.

	Ограничения этого файла: один минимальный ClientHello без расширений; разбор расширений
	вынесен в отдельную функцию-заготовку. Нет поддержки TLS 1.3-only форматов внутри записи.

	---------------------------------------------------------------------------
	Как написать (порядок работы)
	---------------------------------------------------------------------------

	1) Опорная спецификация: RFC 5246 (TLS 1.2) раздел ClientHello; уровень записи — тот же RFC
	   (структура TLSPlaintext). Для TLS 1.3 доп. нюансы в RFC 8446, но каркас ClientHello тот же.

	2) Нарисовать на бумаге «ленту байтов»: сначала 5 байт записи, потом handshake-заголовок
	   (1+3 байта длины), потом поля ClientHello по порядку. Везде проверять: хватает ли len(buf).

	3) Читать только big-endian: uint16 = buf[i]<<8 | buf[i+1], uint24 = b0<<16|b1<<8|b2.
	   После каждого поля сдвигать индекс i на прочитанную длину (особенно session_id, suites,
	   extensions — они переменной длины).

	4) Сначала написать «сборщик» buildMinimal…, вывести hex.EncodeToString и сверить глазами
	   с Wireshark (фильтр ssl.handshake.type == 1) на своём захвате — так проще отлаживать.

	5) Потом написать разбор в обратном порядке уровней: parseRecord → parseHandshake →
	   parseClientHelloBody. На каждом шаге: if len(data) < нужное { return err }.

	6) Расширения: это список TLV (type uint16, length uint16, value). В цикле while остаток > 0
	   читать очередное расширение; тип 0 = server_name (SNI), 10 = supported_groups и т.д.
	   (IANA TLS ExtensionType Values).

	7) Не смешивать с TCP: в реальном PCAP сначала взять payload TCP после трёхстороннего
	   рукопожатия; если пакетов несколько — нужна реассембляция (для учебы берите один фрагмент).

	8) Тесты: сохранить эталонный []byte из hex-строки (encoding/hex.DecodeString) и прогнать парсер.

	============================================================================
*/

const (
	recordTypeHandshake  byte = 22 // 0x16 — в записи лежит handshake
	handshakeClientHello byte = 1  // 0x01 — тип сообщения ClientHello
)

// buildMinimalClientHello собирает один валидный фрагмент: TLS record + handshake + ClientHello.
// session id пустой, один cipher suite (TLS_AES_128_GCM_SHA256 0x1301), без расширений.
func buildMinimalClientHello() []byte {
	var ch []byte // сюда складываем только тело ClientHello (без handshake-заголовка)

	ch = append(ch, 0x03, 0x03) // client_version: TLS 1.2 (0x0303) — типичный учебный выбор
	for i := 0; i < 32; i++ {   // Random — 32 байта; в примере нули (в жизни — случайные)
		ch = append(ch, 0x00)
	}
	ch = append(ch, 0x00)       // session_id length = 0 (сессии нет)
	ch = append(ch, 0x00, 0x02) // cipher_suites length = 2 байта данных — один suite
	ch = append(ch, 0x13, 0x01) // один suite: TLS_AES_128_GCM_SHA256 (TLS 1.3 suite id)
	ch = append(ch, 0x01, 0x00) // compression_methods: len=1, метод null (0)
	ch = append(ch, 0x00, 0x00) // extensions length = 0 — без расширений (минимальный пакет)

	hsLen := len(ch) // длина тела ClientHello — пойдёт в uint24

	hs := make([]byte, 0, 4+hsLen)                                // handshake: 1 байт тип + 3 байта длины + тело
	hs = append(hs, handshakeClientHello)                         // HandshakeType = ClientHello
	hs = append(hs, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen)) // uint24 BE длина ch
	hs = append(hs, ch...)                                        // само тело ClientHello

	recLen := len(hs) // длина payload записи = весь handshake-сообщение

	out := make([]byte, 0, 5+recLen)                 // TLS record: 5 байт заголовка + payload
	out = append(out, recordTypeHandshake)           // ContentType = handshake
	out = append(out, 0x03, 0x01)                    // legacy record version TLS 1.0 (частая практика)
	out = append(out, byte(recLen>>8), byte(recLen)) // uint16 BE длина hs
	out = append(out, hs...)                         // handshake целиком
	return out
}

// parseTLSRecord разбирает первые 5 байт и возвращает тип, версию записи, payload.
func parseTLSRecord(data []byte) (contentType byte, recordVersion uint16, payload []byte, err error) {
	if len(data) < 5 { // меньше заголовка записи — ошибка
		return 0, 0, nil, errors.New("tls: короткая запись (нужно минимум 5 байт)")
	}
	contentType = data[0]                                // тип фрагмента
	recordVersion = uint16(data[1])<<8 | uint16(data[2]) // версия записи (legacy)
	n := int(data[3])<<8 | int(data[4])                  // длина payload
	if len(data) < 5+n {                                 // в буфере нет всех байт payload
		return 0, 0, nil, errors.New("tls: обрезан payload записи")
	}
	payload = data[5 : 5+n] // срез внутри записи — одно или несколько handshake-сообщений
	return contentType, recordVersion, payload, nil
}

// parseHandshakeClientHello из payload handshake достаёт тип, длину и тело ClientHello.
func parseHandshakeClientHello(payload []byte) (msgType byte, body []byte, err error) {
	if len(payload) < 4 { // минимум: тип + 3 байта длины
		return 0, nil, errors.New("tls: короткий handshake")
	}
	msgType = payload[0]                                            // тип сообщения (ожидаем 1)
	n := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3]) // uint24 BE длина тела
	if len(payload) < 4+n {                                         // тело не помещается
		return 0, nil, errors.New("tls: обрезано тело handshake")
	}
	body = payload[4 : 4+n] // тело ClientHello
	return msgType, body, nil
}

// parseClientHelloBody разбирает тело ClientHello по полям (без расширений внутри — только длина 0).
func parseClientHelloBody(body []byte) error {
	if len(body) < 2+32+1+2+2 { // версия + random + минимум для suites + compression + extensions len
		return errors.New("tls: слишком короткое тело ClientHello")
	}
	i := 0                                        // текущий индекс в body
	ver := uint16(body[i])<<8 | uint16(body[i+1]) // client_version
	i += 2
	fmt.Printf("  client_version: 0x%04x (%d)\n", ver, ver)
	fmt.Printf("  random (32 байт): %s\n", hex.EncodeToString(body[i:i+32]))
	i += 32
	sidLen := int(body[i]) // длина session id
	i++
	if len(body) < i+sidLen+2 { // не хватает данных
		return errors.New("tls: обрезан session id или дальше")
	}
	if sidLen > 0 { // если сессия не пустая — показать
		fmt.Printf("  session_id (%d байт): %s\n", sidLen, hex.EncodeToString(body[i:i+sidLen]))
	} else {
		fmt.Printf("  session_id: пусто\n")
	}
	i += sidLen
	csLen := int(body[i])<<8 | int(body[i+1]) // длина списка cipher suites в байтах
	i += 2
	if len(body) < i+csLen { // список suites не влезает
		return errors.New("tls: обрезан список cipher suites")
	}
	fmt.Printf("  cipher_suites (длина %d байт, %d suite):", csLen, csLen/2)
	for j := 0; j < csLen; j += 2 { // каждый suite — 2 байта BE
		id := uint16(body[i+j])<<8 | uint16(body[i+j+1])
		fmt.Printf(" 0x%04x", id)
	}
	fmt.Println()
	i += csLen
	if len(body) < i+1 { // compression methods
		return errors.New("tls: нет compression_methods")
	}
	cmLen := int(body[i]) // число байт методов сжатия
	i++
	if len(body) < i+cmLen+2 { // + длина extensions (2 байта)
		return errors.New("tls: обрезаны compression или extensions")
	}
	fmt.Printf("  compression_methods (%d байт): %s\n", cmLen, hex.EncodeToString(body[i:i+cmLen]))
	i += cmLen
	extLen := int(body[i])<<8 | int(body[i+1]) // длина блока расширений
	i += 2
	fmt.Printf("  extensions length: %d\n", extLen)
	if extLen > 0 { // если бы были расширения — разбирать дальше по TLV
		if len(body) < i+extLen {
			return errors.New("tls: обрезан блок расширений")
		}
		preview := extLen // сколько байт расширений показать в hex
		if preview > 32 { // не раздувать вывод
			preview = 32
		}
		fmt.Printf("  extensions (сырой hex, первые байты): %s\n", hex.EncodeToString(body[i:i+preview]))
	}
	return nil // разбор успешен
}

func main() {
	raw := buildMinimalClientHello()                                    // собрать минимальный пакет
	fmt.Println("=== Синтетический TLS Record + ClientHello (hex) ===") // заголовок секции
	fmt.Println(hex.EncodeToString(raw))                                // полный дамп одной строкой hex
	fmt.Println()                                                       // пустая строка

	ct, rv, pl, err := parseTLSRecord(raw) // шаг 1: отделить заголовок записи и payload
	if err != nil {                        // если буфер битый
		fmt.Println("ошибка parseTLSRecord:", err) // сообщить и выйти
		return
	}
	fmt.Println("=== TLS Record (заголовок) ===")
	fmt.Printf("  ContentType: %d (handshake=22)\n", ct) // должен быть 22
	fmt.Printf("  record version: 0x%04x\n", rv)         // например 0x0301
	fmt.Printf("  payload len: %d\n", len(pl))           // длина handshake-сообщения

	msgType, chBody, err := parseHandshakeClientHello(pl) // шаг 2: handshake → тело CH
	if err != nil {
		fmt.Println("ошибка parseHandshakeClientHello:", err)
		return
	}
	fmt.Println("=== Handshake ===")
	fmt.Printf("  handshake type: %d (ClientHello=1)\n", msgType) // ожидается 1
	fmt.Println("=== ClientHello (тело) ===")
	if err := parseClientHelloBody(chBody); err != nil { // шаг 3: поля ClientHello
		fmt.Println("ошибка parseClientHelloBody:", err)
	}
}
