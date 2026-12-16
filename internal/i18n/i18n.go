package i18n

import "strings"

// Lang is a UI language code.
type Lang string

const (
	RU Lang = "ru"
	EN Lang = "en"
)

// Normalize returns ru or en.
func Normalize(s string) Lang {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "en") {
		return EN
	}
	return RU
}

var catalog = map[Lang]map[string]string{
	RU: {
		"laps.title":         "Пароли локальных администраторов · LAPS",
		"laps.schema":        "Схема LAPS в каталоге",
		"laps.schemaMissing": "Расширение LAPS не найдено в схеме компьютеров AD.",
		"laps.computer":      "Имя учётной записи компьютера",
		"laps.lookup":        "Проверить компьютер",
		"laps.pending":       "Срок действия сброшен. Ожидается обработка политики LAPS на компьютере.",
		"laps.expiration":    "Срок действия пароля",
		"laps.rotateHint":    "Компьютер с действующей политикой LAPS создаст новый пароль при следующей обработке политики.",
		"laps.confirm":       "Подтверждаю запрос нового пароля",
		"laps.rotate":        "Запросить новый пароль",
		"laps.noExpiration":  "Срок действия пароля отсутствует. Проверьте применение политики LAPS на компьютере.",
		"laps.requested":     "Запрос ротации записан в каталог.",

		"nav.directoryTrash":    "Корзина каталога",
		"trash.hint":            "Здесь показаны удалённые объекты, которые ещё хранит контроллер домена.",
		"trash.preview":         "Проверить восстановление",
		"trash.destination":     "Объект будет восстановлен по адресу",
		"trash.restoreHint":     "SID и GUID сохраняются. Состав восстановленных атрибутов и связей зависит от того, что сохранил контроллер. Дочерние объекты восстанавливаются отдельно.",
		"trash.disabled":        "Учётная запись будет восстановлена отключённой.",
		"trash.confirm":         "Подтверждаю восстановление объекта",
		"trash.restore":         "Восстановить",
		"trash.cancel":          "Отмена",
		"trash.search":          "Имя, класс или контейнер",
		"trash.find":            "Найти",
		"trash.name":            "Имя",
		"trash.class":           "Класс",
		"trash.parent":          "Исходный контейнер",
		"trash.changed":         "Последнее изменение",
		"trash.action":          "Действие",
		"trash.noMatches":       "Подходящие объекты не найдены.",
		"trash.empty":           "Корзина пуста.",
		"trash.restored":        "Объект восстановлен.",
		"trash.accountType":     "Восстановление этого типа учётной записи недоступно.",
		"trash.unsupported":     "Для этого класса доступен просмотр.",
		"trash.missingMetadata": "Недостаточно данных об исходном расположении или версии объекта.",
		"trash.parentMissing":   "Сначала восстановите исходный контейнер.",
		"trash.nameOccupied":    "По исходному адресу уже существует объект.",
		"trash.accountOccupied": "Имя учётной записи уже занято.",

		"nav.self":          "Личный кабинет",
		"self.title":        "Личный кабинет",
		"nav.sections":      "Разделы",
		"app.name":          "sambaadm",
		"nav.dashboard":     "Дашборд",
		"nav.users":         "Пользователи",
		"nav.groups":        "Группы",
		"nav.computers":     "Компьютеры",
		"nav.ou":            "OU",
		"nav.trusts":        "Доверия",
		"nav.repl":          "Репликация",
		"nav.sites":         "Сайты и службы",
		"nav.dns":           "DNS",
		"nav.gpo":           "GPO",
		"nav.domain":        "Домен",
		"nav.shares":        "Общие папки",
		"nav.printers":      "Принтеры",
		"nav.audit":         "Аудит",
		"nav.settings":      "Настройки",
		"nav.logout":        "Выход",
		"shares.create":     "Новая общая папка",
		"shares.acl":        "Права на каталог",
		"shares.hint":       "Локальный smb.conf: шары, каталоги и POSIX ACL.",
		"printers.create":   "Новый принтер",
		"printers.hint":     "Печатные шары Samba и очереди CUPS.",
		"login.title":       "Вход",
		"login.subtitle":    "Администрирование Samba4 AD",
		"login.username":    "Логин",
		"login.password":    "Пароль",
		"login.submit":      "Войти",
		"login.error.form":  "Некорректная форма",
		"login.error.empty": "Укажите логин и пароль",
		"login.error.ldap":  "LDAP недоступен",
		"login.error.auth":  "Неверный логин или пароль",
		"dashboard.title":   "Дашборд",
		"dashboard.hint":    "Состояние подключения к контроллеру домена.",
		"audit.title":       "Журнал аудита",
		"audit.time":        "Время (UTC)",
		"audit.actor":       "Учётная запись",
		"audit.role":        "Роль",
		"audit.action":      "Действие",
		"audit.target":      "Объект",
		"audit.result":      "Результат",
		"audit.empty":       "Нет записей",
		"audit.hint":        "Последние события панели. Время указано в UTC.",
		"settings.title":    "Настройки",
		"settings.lang":     "Язык интерфейса",
		"settings.save":     "Сохранить",
		"common.error":      "Ошибка",
		"common.no_data":    "Нет данных",

		"audit.logging":          "Логирование приложения",
		"audit.logging_level":    "Уровень",
		"audit.logging_file":     "Файл журнала",
		"audit.logging_disabled": "Файловый журнал отключён",
	},
	EN: {
		"laps.title":         "Local administrator passwords · LAPS",
		"laps.schema":        "Directory LAPS schema",
		"laps.schemaMissing": "The LAPS extension was not found on the AD computer class.",
		"laps.computer":      "Computer account name",
		"laps.lookup":        "Check computer",
		"laps.pending":       "Expiration cleared. Waiting for the computer to process its LAPS policy.",
		"laps.expiration":    "Password expires",
		"laps.rotateHint":    "A computer with an active LAPS policy generates a new password on its next policy cycle.",
		"laps.confirm":       "Confirm password rotation request",
		"laps.rotate":        "Request a new password",
		"laps.noExpiration":  "No password expiration is recorded. Check the computer’s LAPS policy.",
		"laps.requested":     "The rotation request was saved in the directory.",

		"nav.directoryTrash":    "Directory recycle bin",
		"trash.hint":            "Shows deleted objects still retained by the domain controller.",
		"trash.preview":         "Preview restore",
		"trash.destination":     "Restore destination",
		"trash.restoreHint":     "The SID and GUID are preserved. Recovered attributes and links depend on what the controller retained. Restore child objects separately.",
		"trash.disabled":        "The account will be restored disabled.",
		"trash.confirm":         "Confirm object restore",
		"trash.restore":         "Restore",
		"trash.cancel":          "Cancel",
		"trash.search":          "Name, class or container",
		"trash.find":            "Search",
		"trash.name":            "Name",
		"trash.class":           "Class",
		"trash.parent":          "Original container",
		"trash.changed":         "Last changed",
		"trash.action":          "Action",
		"trash.noMatches":       "No matching objects.",
		"trash.empty":           "The recycle bin is empty.",
		"trash.restored":        "Object restored.",
		"trash.accountType":     "Restore is unavailable for this account type.",
		"trash.unsupported":     "This class is view only.",
		"trash.missingMetadata": "The original location or object revision is unavailable.",
		"trash.parentMissing":   "Restore the original container first.",
		"trash.nameOccupied":    "An object already exists at the original location.",
		"trash.accountOccupied": "The account name is already in use.",

		"nav.self":          "My account",
		"self.title":        "My account",
		"nav.sections":      "Sections",
		"app.name":          "sambaadm",
		"nav.dashboard":     "Dashboard",
		"nav.users":         "Users",
		"nav.groups":        "Groups",
		"nav.computers":     "Computers",
		"nav.ou":            "OU",
		"nav.trusts":        "Trusts",
		"nav.repl":          "Replication",
		"nav.sites":         "Sites and Services",
		"nav.dns":           "DNS",
		"nav.gpo":           "GPO",
		"nav.domain":        "Domain",
		"nav.shares":        "Shares",
		"nav.printers":      "Printers",
		"nav.audit":         "Audit",
		"nav.settings":      "Settings",
		"nav.logout":        "Sign out",
		"shares.create":     "New share",
		"shares.acl":        "Directory permissions",
		"shares.hint":       "Local smb.conf: shares, directories and POSIX ACLs.",
		"printers.create":   "New printer share",
		"printers.hint":     "Samba printable shares and CUPS queues.",
		"login.title":       "Sign in",
		"login.subtitle":    "Samba4 AD administration",
		"login.username":    "Username",
		"login.password":    "Password",
		"login.submit":      "Sign in",
		"login.error.form":  "Invalid form",
		"login.error.empty": "Username and password required",
		"login.error.ldap":  "LDAP unavailable",
		"login.error.auth":  "Invalid username or password",
		"dashboard.title":   "Dashboard",
		"dashboard.hint":    "Domain controller connection status.",
		"audit.title":       "Audit log",
		"audit.time":        "Time (UTC)",
		"audit.actor":       "Account",
		"audit.role":        "Role",
		"audit.action":      "Action",
		"audit.target":      "Target",
		"audit.result":      "Result",
		"audit.empty":       "No entries",
		"audit.hint":        "Latest console events. Times are shown in UTC.",
		"settings.title":    "Settings",
		"settings.lang":     "Interface language",
		"settings.save":     "Save",
		"common.error":      "Error",
		"common.no_data":    "No data",

		"audit.logging":          "Application logging",
		"audit.logging_level":    "Level",
		"audit.logging_file":     "Log file",
		"audit.logging_disabled": "File logging is disabled",
	},
}

// T translates a key for the given language.
func T(lang Lang, key string) string {
	lang = Normalize(string(lang))
	if m, ok := catalog[lang]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	if m, ok := catalog[RU]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	return key
}
