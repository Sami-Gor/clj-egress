(ns build
  "Build tasks for com.github.Sami-Gor/clj-egress (tools.build)."
  (:require [clojure.tools.build.api :as b]))

(def lib 'com.github.Sami-Gor/clj-egress)
(def version "0.1.0")
(def class-dir "target/classes")
(def jar-file (format "target/clj-egress-%s.jar" version))
(def scm-url "https://github.com/Sami-Gor/clj-egress")

(def ^:private basis
  (delay (b/create-basis {:project "deps.edn"})))

(defn clean
  "Delete build artifacts in target/."
  [_]
  (b/delete {:path "target"})
  (println "Cleaned target/"))

(defn jar
  "Write pom.xml (MIT license + SCM metadata), copy sources and build the JAR."
  [_]
  (clean nil)
  (b/write-pom {:class-dir class-dir
                :lib lib
                :version version
                :basis @basis
                :src-dirs ["src"]
                :scm {:url scm-url
                      :connection (str "scm:git:" scm-url ".git")
                      :developerConnection (str "scm:git:ssh://git@github.com/Sami-Gor/clj-egress.git")
                      :tag (str "v" version)}
                :pom-data [[:description "SSRF-safe HTTP client for Clojure (JVM)"]
                           [:licenses
                            [:license
                             [:name "MIT License"]
                             [:url "https://opensource.org/licenses/MIT"]
                             [:distribution "repo"]]]]})
  (b/copy-dir {:src-dirs ["src"]
               :target-dir class-dir})
  ;; MIT requires the license notice to accompany copies of the software.
  (b/copy-file {:src "LICENSE"
                :target (str class-dir "/META-INF/LICENSE")})
  (b/jar {:class-dir class-dir
          :jar-file jar-file})
  (println "Built" jar-file))

(defn install
  "Build the JAR and install it into the local ~/.m2 repository."
  [_]
  (jar nil)
  (b/install {:basis @basis
              :lib lib
              :version version
              :jar-file jar-file
              :class-dir class-dir})
  (println "Installed" (str lib) version "to local ~/.m2"))
