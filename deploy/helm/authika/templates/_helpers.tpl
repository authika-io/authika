{{- define "authika.name" -}}
{{- if eq .Release.Name .Chart.Name }}{{ .Chart.Name }}{{ else }}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 52 | trimSuffix "-" }}{{ end }}
{{- end }}

{{- define "authika.selector" -}}
app.kubernetes.io/name: authika
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "authika.labels" -}}
{{ include "authika.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "authika.image" -}}
{{- if .digest }}{{ .repository }}@{{ .digest }}
{{- else }}{{ .repository }}:{{ required "Set image.tag or image.digest" .tag }}{{ end }}
{{- end }}

{{- /* Reject settings that are valid alone but unsafe together. */ -}}
{{- define "authika.validate" -}}
{{- $auto := .Values.autoscaling -}}
{{- if and $auto.enabled (gt (int64 $auto.minReplicas) (int64 $auto.maxReplicas)) }}
{{- fail "autoscaling.minReplicas exceeds autoscaling.maxReplicas" }}
{{- end }}
{{- if .Values.database.existingSecret }}
{{- $most := add 1 (ternary $auto.maxReplicas .Values.replicaCount $auto.enabled) }}
{{- $needed := mul $most .Values.database.connectionsPerReplica }}
{{- if gt $needed (int64 .Values.database.connectionBudget) }}
{{- fail (printf "%d pods during a rollout can open %d database connections, above database.connectionBudget" $most $needed) }}
{{- end }}
{{- end }}
{{- end }}
