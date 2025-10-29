{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms   #-}
{-# OPTIONS_GHC -Wno-unused-top-binds #-}

import           Control.Monad.IO.Class (liftIO)
import           Crypto.Cipher.AES      (AES256)
import           Crypto.Cipher.Types    (BlockCipher (..), IV, cbcDecrypt,
                                         cbcEncrypt, cipherInit, makeIV)
import           Crypto.Error           (throwCryptoError)
import           Crypto.Hash            (Digest, SHA256 (..), hash)
import           Crypto.Random          (getRandomBytes)
import qualified Data.ByteArray         as BA
import qualified Data.ByteString        as BS
import qualified Data.ByteString.Char8  as BSC
import qualified Data.Text              as T
import qualified Data.Text.Encoding     as TE
import qualified Data.Text.IO           as TIO
import           Database.SQLite.Simple
import           Servant.Client         (ClientEnv)
import           Telegram.Bot.API       (Chat (..), ChatId (..), Message (..),
                                         Token (..), Update (..),
                                         defaultTelegramClientEnv)
import           Telegram.Bot.Simple

-- не смотрите
type Текст = T.Text
type Байты = BS.ByteString
type Соединение = Connection
type Токен = Token
type Обновление = Update
type Сообщение = Message
type Чат = Chat
type ИдентификаторЧата = ChatId
type АЕС256 = AES256
type ВекторИнициализации a = IV a
type ДайджестSHA256 = Digest SHA256
type Только a = Only a
type ПриложениеБота м д = BotApp м д
type Эффект д м = Eff д м
type ВводВывод a = IO a
type Возможно a = Maybe a
type Целое = Int
type Логическое = Bool
type Список a = [a]
type Пара a b = (a, b)
type Тройка a b c = (a, b, c)
type МБот a = BotM a
type КлиентОкружение = ClientEnv
type Строка = String

ответТекстом :: Текст -> МБот ()
ответТекстом = replyText

запуститьБота_ :: ПриложениеБота м д -> КлиентОкружение -> ВводВывод ()
запуститьБота_ = startBot_

окружениеТелеграмаПоУмолчанию :: Токен -> ВводВывод КлиентОкружение
окружениеТелеграмаПоУмолчанию = defaultTelegramClientEnv

обновлениеСообщение :: Обновление -> Возможно Сообщение
обновлениеСообщение = updateMessage

сообщениеТекст :: Сообщение -> Возможно Текст
сообщениеТекст = messageText

чатИд :: Чат -> ИдентификаторЧата
чатИд = chatId

сообщениеЧат :: Сообщение -> Чат
сообщениеЧат = messageChat

запрос :: (FromRow r, ToRow q) => Соединение -> Query -> q -> ВводВывод (Список r)
запрос = query
выполнить :: ToRow q => Соединение -> Query -> q -> ВводВывод ()
выполнить = execute
открыть :: Строка -> ВводВывод Соединение
открыть = open

pattern Только :: a -> Only a
pattern Только x = Only x

pattern Токен :: Текст -> Токен
pattern Токен x = Token x

pattern ИдентификаторЧатаК :: Integer -> ChatId
pattern ИдентификаторЧатаК x = ChatId x

pattern ЧтоТо :: a -> Maybe a
pattern ЧтоТо x = Just x

pattern Ничего :: Maybe a
pattern Ничего = Nothing

pattern Истина :: Bool
pattern Истина = True

pattern Ложь :: Bool
pattern Ложь = False

pattern Лево :: a -> Either a b
pattern Лево x = Left x

pattern Право :: b -> Either a b
pattern Право x = Right x

{-# COMPLETE ЧтоТо, Ничего #-}
-- теперь смотрите

pkcs7Дополнить :: Целое -> Байты -> Байты
pkcs7Дополнить размерБлока байты =
    let длина = BS.length байты
        длинаДоп = размерБлока - (длина `mod` размерБлока)
        байтДоп = fromIntegral длинаДоп
    in байты <> BS.replicate длинаДоп байтДоп

pkcs7УдалитьДополнение :: Целое -> Байты -> Возможно Байты
pkcs7УдалитьДополнение размерБлока байты =
    let длина = BS.length байты in
    if длина == 0 then Nothing else
      let длинаДоп = fromIntegral (BS.last байты) :: Целое in
      if длинаДоп <= 0 || длинаДоп > размерБлока || длинаДоп > длина then Nothing else
        let (тело, дополнение) = BS.splitAt (длина - длинаДоп) байты in
        if BS.all (== fromIntegral длинаДоп) дополнение then Just тело else Nothing

получитьКлюч32 :: Байты -> Байты
получитьКлюч32 ключПользователя = BA.convert (hash ключПользователя :: ДайджестSHA256)

инициализироватьAES256 :: Байты -> АЕС256
инициализироватьAES256 ключ = throwCryptoError (cipherInit ключ)

зашифроватьAES256 :: АЕС256 -> ВекторИнициализации АЕС256 -> Байты -> Байты
зашифроватьAES256 шифр iv открытыйТекст = cbcEncrypt шифр iv открытыйТекст

расшифроватьAES256 :: АЕС256 -> ВекторИнициализации АЕС256 -> Байты -> Байты
расшифроватьAES256 шифр iv шифртекст = cbcDecrypt шифр iv шифртекст

создатьСхема :: Соединение -> ВводВывод ()
создатьСхема соединение =
    выполнить соединение "CREATE TABLE IF NOT EXISTS user_data (user_id TEXT PRIMARY KEY, encrypted_data BLOB NOT NULL)" ()

зашифроватьДанные :: Соединение -> Текст -> Байты -> Байты -> ВводВывод ()
зашифроватьДанные соединение пользователь данные ключПользователя = do
    let ключ = получитьКлюч32 ключПользователя
    let шифр = инициализироватьAES256 ключ
    байтыIV <- (getRandomBytes 16 :: ВводВывод Байты)
    let iv = maybe (error "Некорректная длина IV") id (makeIV байтыIV :: Maybe (IV AES256))
    let шифртекст = зашифроватьAES256 шифр iv (pkcs7Дополнить 16 данные)
    let полезнаяНагрузка = байтыIV <> шифртекст
    выполнить соединение "CREATE TABLE IF NOT EXISTS user_data (user_id TEXT PRIMARY KEY, encrypted_data BLOB NOT NULL)" ()
    выполнить соединение "INSERT OR REPLACE INTO user_data (user_id, encrypted_data) VALUES (?,?)" (пользователь, полезнаяНагрузка)

расшифроватьДанные :: Соединение -> Текст -> Байты -> ВводВывод (Возможно Байты)
расшифроватьДанные соединение пользователь ключПользователя = do
    let ключ = получитьКлюч32 ключПользователя
    строки <- запрос соединение "SELECT encrypted_data FROM user_data WHERE user_id = ?" (Только пользователь) :: ВводВывод (Список (Только Байты))
    case строки of
      (Только полезнаяНагрузка : _) | BS.length полезнаяНагрузка >= 16 -> do
          let (байтыIV, шифртекст) = BS.splitAt 16 полезнаяНагрузка
          case (makeIV байтыIV :: Возможно (ВекторИнициализации АЕС256)) of
            Ничего -> pure Ничего
            ЧтоТо iv -> do
              let шифр = инициализироватьAES256 ключ
              let сДополнением = расшифроватьAES256 шифр iv шифртекст
              case pkcs7УдалитьДополнение 16 сДополнением of
                ЧтоТо байты -> pure (ЧтоТо байты)
                Ничего      -> pure Ничего
      _ -> return Nothing

сгенерироватьПароль :: Целое -> ВводВывод Текст
сгенерироватьПароль длина = do
    байты <- getRandomBytes длина :: ВводВывод Байты
    let набор = BSC.pack "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.?/"
        нНабора = BS.length набор
        выбрать b = BS.index набор (fromIntegral b `mod` нНабора)
        парольBS = BS.pack (map выбрать (BS.unpack байты))
    return (TE.decodeUtf8 парольBS)

data Модель = Модель { соединениеБД :: Соединение, текстСправки :: Текст }

data Действие
  = БезДействия
  | КомандаСтарт
  | КомандаЗашифровать Текст Текст
  | КомандаРасшифровать Текст Текст
  | КомандаПароль (Возможно Целое)

приложениеБота :: Токен -> Модель -> ПриложениеБота Модель Действие
приложениеБота _токен _модель = BotApp
  { botInitialModel = _модель
  , botAction = \обновление _м -> Just (разобратьДействие обновление)
  , botHandler = обработатьДействие
  , botJobs = []
  }

разобратьДействие :: Обновление -> Действие
разобратьДействие обновление = case текстСообщения обновление of
  Just т
    | "/start" `T.isPrefixOf` т -> КомандаСтарт
    | "/encrypt" `T.isPrefixOf` т ->
        case идентификаторЧата обновление of
          Just uid -> КомандаЗашифровать uid (T.strip (T.drop 8 т))
          Nothing  -> БезДействия
    | "/decrypt" `T.isPrefixOf` т ->
        case идентификаторЧата обновление of
          Just uid -> КомандаРасшифровать uid (T.strip (T.drop 8 т))
          Nothing  -> БезДействия
    | "/genpswd" `T.isPrefixOf` т ->
        let арг = T.strip (T.drop 8 т)
        in case reads (T.unpack арг) of
             [(дл, _)] -> КомандаПароль (Just дл)
             _         -> КомандаПароль Nothing
    | otherwise -> БезДействия
  _ -> БезДействия

обработатьДействие :: Действие -> Модель -> Эффект Действие Модель
обработатьДействие действие м@Модель{ соединениеБД = соединение, текстСправки = тСправки } = case действие of
  КомандаСтарт -> м <# do
    ответТекстом тСправки
    pure БезДействия
  КомандаЗашифровать uid остаток -> м <# do
    case разобратьШифрование остаток of
      Nothing -> ответТекстом "Использование: /encrypt <key> <data>" >> pure БезДействия
      Just (ключТекст, данныеТекст) -> do
        let ключБС = TE.encodeUtf8 ключТекст
        let данныеБС = TE.encodeUtf8 данныеТекст
        liftIO $ зашифроватьДанные соединение uid данныеБС ключБС
        ответТекстом "Данные зашифрованы и сохранены"
        pure БезДействия
  КомандаРасшифровать uid остаток -> м <# do
    let ключТекст = T.takeWhile (/= ' ') остаток
    if T.null ключТекст
      then ответТекстом "Использование: /decrypt <key>" >> pure БезДействия
      else do
        let ключБС = TE.encodeUtf8 ключТекст
        мДанные <- liftIO $ расшифроватьДанные соединение uid ключБС
        case мДанные of
          Just бс -> ответТекстом (TE.decodeUtf8 бс) >> pure БезДействия
          Nothing -> ответТекстом "Для этого аккаунта данные не найдены" >> pure БезДействия
  КомандаПароль мДлина -> м <# do
    let длина = maybe 12 id мДлина
    пароль <- liftIO $ сгенерироватьПароль длина
    ответТекстом пароль
    pure БезДействия
  БезДействия -> pure м

разобратьШифрование :: Текст -> Возможно (Пара Текст Текст)
разобратьШифрование т =
  let ключ = T.takeWhile (/= ' ') т
      остаток = T.drop 1 (T.dropWhile (/= ' ') т)
  in if T.null ключ || T.null остаток then Nothing else Just (ключ, остаток)

текстСообщения :: Обновление -> Возможно Текст
текстСообщения обновление = do
  сообщение <- обновлениеСообщение обновление
  сообщениеТекст сообщение

идентификаторЧата :: Обновление -> Возможно Текст
идентификаторЧата обновление = do
  сообщение <- обновлениеСообщение обновление
  let cid = чатИд (сообщениеЧат сообщение)
  pure (T.pack (show cid))

main :: ВводВывод ()
main = do
    строкаТокена <- fmap T.strip (TIO.readFile "токен.txt")
    текстСправкиФайл <- TIO.readFile "справка.txt"
    соединение <- открыть "тест.db"
    let модель = Модель { соединениеБД = соединение, текстСправки = текстСправкиФайл }
    let токен = Токен строкаТокена
    окружение <- окружениеТелеграмаПоУмолчанию токен
    запуститьБота_ (приложениеБота токен модель) окружение
    
