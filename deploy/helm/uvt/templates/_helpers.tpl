{{- define "uvt.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "uvt.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "uvt.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "uvt.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels for one component: (dict "root" $ "component" "backend") */}}
{{- define "uvt.selectorLabels" -}}
app.kubernetes.io/name: {{ include "uvt.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* A pinned image reference: (dict "root" $ "name" "backend") */}}
{{- define "uvt.image" -}}
{{- $img := index .root.Values.image .name -}}
{{- if not $img.repository -}}
{{- fail (printf "image.%s.repository is required: build the %s target of the Dockerfile and push it" .name .name) -}}
{{- end -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- $tag := default .root.Chart.AppVersion $img.tag | toString -}}
{{- if eq $tag "latest" -}}
{{- fail (printf "image.%s.tag: pin a version or set a digest; latest is not allowed" .name) -}}
{{- end -}}
{{- printf "%s:%s" $img.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "uvt.secretName" -}}
{{- default (include "uvt.fullname" .) .Values.existingSecret -}}
{{- end -}}

{{/* Settings for every UVT container. */}}
{{- define "uvt.envFrom" -}}
- configMapRef:
    name: {{ include "uvt.fullname" . }}
- secretRef:
    name: {{ include "uvt.secretName" . }}
{{- end -}}

{{/* Roll pods when their settings change. */}}
{{- define "uvt.configChecksums" -}}
checksum/config: {{ include (print .Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- if not .Values.existingSecret }}
checksum/secret: {{ include (print .Template.BasePath "/secret.yaml") . | sha256sum }}
{{- end }}
{{- end -}}

{{- define "uvt.migrateInit" -}}
{{- if .Values.migrations.enabled }}
initContainers:
  - name: migrate
    image: {{ include "uvt.image" (dict "root" . "name" "backend") }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    # Waits on a PostgreSQL advisory lock while another pod migrates.
    command: ["flask", "db", "upgrade"]
    envFrom:
      {{- include "uvt.envFrom" . | nindent 6 }}
    env:
      # The schema check logs an empty or behind schema as info here: this
      # container exists to migrate it (backend/schema_guard.py).
      - name: UVT_MIGRATION_RUN
        value: "1"
    securityContext:
      {{- toYaml .Values.securityContext | nindent 6 }}
    {{- with .Values.migrations.resources }}
    resources:
      {{- toYaml . | nindent 6 }}
    {{- end }}
{{- end }}
{{- end -}}

{{- define "uvt.dataVolume" -}}
- name: data
  {{- if .Values.persistence.enabled }}
  persistentVolumeClaim:
    claimName: {{ default (printf "%s-data" (include "uvt.fullname" .)) .Values.persistence.existingClaim }}
  {{- else }}
  emptyDir: {}
  {{- end }}
- name: tmp
  emptyDir: {}
{{- end -}}

{{- define "uvt.dataMounts" -}}
- name: data
  mountPath: /app/instance
- name: tmp
  mountPath: /tmp
{{- end -}}

{{- define "uvt.podExtras" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
