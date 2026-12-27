package subformat

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/safe"
)

// Only constants defined here and numeric HTTP statuses are safe for the UI.
// Raw errors can contain the full URL, response text or credentials.
type notice string

func (n notice) Error() string { return string(n) }

const (
	badLink     notice = "[URL] Нужна полная ссылка https:// или vless:// без кавычек."
	badNode     notice = "[VLESS] Проверьте адрес, порт и параметры ссылки VLESS."
	limit       notice = "[LIMIT] Лимит составляет 256 серверов и 8192 байта на ссылку."
	large       notice = "[SIZE] Размер подписки превышает 2 МиБ."
	empty       notice = "[EMPTY] Сервер вернул пустую подписку."
	webpage     notice = "[HTML] Получена веб-страница. Нужна ссылка для импорта в приложение, а не страница управления."
	jsonFormat  notice = "[JSON] Нет подходящих узлов VLESS в JSON. Запросите у провайдера подписку VLESS в формате Base64."
	other       notice = "[FORMAT] Нет строк VLESS. Поддерживаются открытые ссылки, Base64 и типовые профили Xray JSON."
	encrypted   notice = "[HAPP] Зашифрованная ссылка Happ. Нужна обычная HTTPS-подписка от провайдера."
	blocked     notice = "[ADDRESS] DNS или ссылка указывает на локальный или служебный адрес. Проверьте режим TUN и DNS."
	dnsFailure  notice = "[DNS] Не удалось определить IP сервера подписки. Проверьте DNS и подключение."
	timedOut    notice = "[TIMEOUT] Сервер подписки не ответил вовремя. Проверьте соединение и повторите попытку."
	certificate notice = "[CERT] Проверка сертификата не пройдена. Проверьте дату Windows и адрес подписки."
	connection  notice = "[NETWORK] Ошибка соединения с сервером подписки. Проверьте доступность провайдера."
	readFailure notice = "[READ] Не удалось дочитать ответ сервера подписки."
	redirect    notice = "[REDIRECT] Перенаправление заблокировано. Запросите прямую HTTPS-ссылку на подписку."
	sameHost    notice = "[REDIRECT_SAME] Сервер перенаправляет внутри того же сайта. Повторите с -follow-same-origin."
)

func Describe(err error) string {
	var n notice
	if errors.As(err, &n) {
		return string(n)
	}
	return "[INPUT] Не удалось обработать подписку. Проверьте формат ссылки."
}

func networkNotice(err error, fallback notice) notice {
	var cert *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, safe.ErrDNS):
		return dnsFailure
	case errors.Is(err, safe.ErrNonPublic):
		return blocked
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return timedOut
	case errors.As(err, &cert):
		return certificate
	}
	return fallback
}

func httpNotice(code int) notice {
	hint := "Сервер подписки вернул ошибку."
	switch code {
	case 204:
		return empty
	case 401, 403:
		hint = "Доступ отклонён. Уточните у провайдера, разрешены ли сторонние клиенты."
	case 404, 410:
		hint = "Подписка не найдена. Скопируйте актуальную ссылку у провайдера."
	case 429:
		hint = "Слишком много запросов. Повторите позже."
	}
	return notice(fmt.Sprintf("[HTTP_%d] %s", code, hint))
}

// Keep credentials within the exact HTTPS authority. Each dial rechecks DNS.
func sameOrigin(next, original *http.Request) bool {
	return next.URL.Scheme == "https" && original.URL.Scheme == "https" &&
		next.URL.User == nil && next.URL.Opaque == "" && strings.EqualFold(next.URL.Host, original.URL.Host)
}

func limitedRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) > 3 || !sameOrigin(req, via[0]) {
		return http.ErrUseLastResponse
	}
	req.Header.Del("Referer")
	return nil
}

func Read(raw string, follow bool) ([]node.Node, error) {
	client := safe.Client(fetchTimeout)
	if follow {
		client.CheckRedirect = limitedRedirect
	}
	return resolve([]string{raw}, client)
}
