(ns qrsl.ssrf.test-support
  "Small helpers for running com.sun.net.httpserver servers in tests."
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.io IOException)
           (java.net InetSocketAddress)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent ExecutorService Executors)))

(defn send-response
  "Write an HTTP response. HEAD and empty bodies are sent with length -1."
  [^HttpExchange ex status body]
  (let [head? (= "HEAD" (.getRequestMethod ex))
        ^bytes b (if (string? body)
                   (.getBytes ^String body StandardCharsets/UTF_8)
                   body)]
    (if (or head? (zero? (alength b)))
      (do (.sendResponseHeaders ex (int status) -1)
          (.close ex))
      (do (.sendResponseHeaders ex (int status) (alength b))
          (with-open [os (.getResponseBody ex)]
            (.write os b))))))

(defn send-redirect [^HttpExchange ex status location]
  (.set (.getResponseHeaders ex) "Location" location)
  (send-response ex status ""))

(defn header-value [^HttpExchange ex header-name]
  (some-> (.getRequestHeaders ex) (.getFirst header-name)))

(defn path [^HttpExchange ex]
  (.getPath (.getRequestURI ex)))

(defn start-server
  "Start an HttpServer on `host` with a random port. Returns
  {:server srv :executor ex :host host :port port :errors atom}. Handler
  exceptions are recorded in :errors (except expected client-cancel
  IOExceptions) and asserted empty by `stop-server`. Throws if bind fails."
  ([handler] (start-server "127.0.0.1" handler))
  ([host handler]
   (let [srv (HttpServer/create (InetSocketAddress. ^String host 0) 0)
         executor (Executors/newVirtualThreadPerTaskExecutor)
         errors (atom [])]
     (.setExecutor srv executor)
     (.createContext srv "/"
                     (reify HttpHandler
                       (handle [_ ex]
                         (try
                           (handler ex)
                           ;; Expected when the client cancels mid-request
                           ;; (budget/timeout tests): ignore only IOExceptions.
                           (catch IOException _ nil)
                           (catch Throwable t
                             (swap! errors conj t)
                             (try (.close ex) (catch Throwable _ nil)))))))
     (.start srv)
     {:server srv
      :executor executor
      :host host
      :port (.getPort (.getAddress srv))
      :errors errors})))

(defn stop-server
  "Stop the server and assert that no unexpected handler errors were recorded."
  [{:keys [server executor errors]}]
  (when server
    (try (.stop ^HttpServer server 0) (catch Exception _ nil)))
  (when executor
    (try (.shutdownNow ^ExecutorService executor) (catch Exception _ nil)))
  (when (seq @errors)
    (throw (ex-info (str "test server handler recorded " (count @errors)
                         " unexpected error(s)")
                    {:errors @errors})))
  true)
