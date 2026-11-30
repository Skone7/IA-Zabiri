
# IA-Zabiri
## Documentación general: funcionamiento, arquitectura y utilidad de los módulos

---

# 1. ¿Qué es IA-Zabiri?

IA-Zabiri es un proyecto orientado a mejorar la capacidad de análisis e investigación de un agente de ciberseguridad integrado en CrowdStrike Falcon Next-Gen SIEM.

Su objetivo principal es proporcionar al agente una metodología de trabajo estructurada para analizar alertas, investigar actividad sospechosa, correlacionar evidencias, evaluar amenazas y generar informes SOC de mayor calidad.

El proyecto está formado por diferentes módulos de instrucciones en formato Markdown (`.md`), diseñados para definir cómo debe trabajar el agente en cada fase de una investigación.

IA-Zabiri no pretende sustituir las capacidades de CrowdStrike ni proporcionar permisos adicionales al agente. Su función es mejorar el uso de las capacidades y los datos a los que el agente ya tenga acceso.

## Objetivos principales

- Mejorar la calidad del análisis de alertas.
- Estandarizar la metodología de investigación.
- Evitar conclusiones precipitadas o sin evidencias.
- Mejorar la identificación de procesos y comportamientos sospechosos.
- Facilitar la correlación entre eventos y entidades.
- Identificar información que falta durante una investigación.
- Mejorar la clasificación y priorización de incidentes.
- Generar informes técnicos y ejecutivos más completos.
- Evaluar objetivamente la calidad de las investigaciones.
- Reducir errores, omisiones y falsos positivos.

---

# 2. Arquitectura general

IA-Zabiri está organizado en ocho módulos independientes que trabajan de forma complementaria.

Cada módulo tiene una responsabilidad concreta dentro del proceso de análisis de una alerta.

| Nº | Módulo | Responsabilidad |
|---|---|---|
| 01 | soc_agent_master_prompt.md | Identidad, comportamiento y reglas generales |
| 02 | alert_triage_engine.md | Análisis inicial y clasificación de alertas |
| 03 | falcon_investigation_playbook.md | Metodología general de investigación |
| 04 | falcon_url_driven_investigation.md | Investigación a partir de una URL de Falcon |
| 05 | falcon_hunting_queries.md | Hunting, búsqueda y correlación de evidencias |
| 06 | soc_report_generator.md | Generación del informe SOC |
| 07 | soc_quality_assurance.md | Control de calidad de la investigación |
| 08 | soc_evaluation_and_testing.md | Evaluación y mejora del agente |

La arquitectura está diseñada de forma modular para facilitar el mantenimiento, la ampliación y la actualización de las instrucciones sin tener que modificar todo el proyecto.

---

# 3. Descripción de los módulos

## MÓDULO 01 — SOC Agent Master Prompt

**Archivo:** `soc_agent_master_prompt.md`

### ¿Qué hace?

Define la identidad, el rol y el comportamiento general del agente de IA-Zabiri.

Establece cómo debe actuar un analista SOC, cuáles son sus responsabilidades y qué principios debe respetar durante una investigación.

### ¿Por qué es útil?

Sin unas reglas generales, el agente puede ofrecer análisis inconsistentes, respuestas demasiado genéricas o conclusiones que no están suficientemente justificadas.

Este módulo proporciona una base común de comportamiento para el resto de las instrucciones.

### ¿Cómo está diseñado?

Como módulo principal de instrucciones generales.

Su función es establecer los principios que deben mantenerse durante todo el proceso:

- Comportamiento de analista SOC.
- Precisión técnica.
- Análisis basado en evidencias.
- Transparencia sobre limitaciones.
- Prohibición de inventar resultados.
- Diferenciación entre hechos y suposiciones.
- Comunicación clara y profesional.

### ¿Para qué sirve?

Para establecer una identidad y una metodología común que permitan que el agente trabaje de forma consistente en todas las investigaciones.

---

## MÓDULO 02 — Alert Triage Engine

**Archivo:** `alert_triage_engine.md`

### ¿Qué hace?

Se encarga del análisis inicial de una alerta de seguridad y de su clasificación.

Su objetivo es comprender qué ha generado la detección, identificar los elementos relevantes y determinar qué nivel de atención requiere.

### ¿Por qué es útil?

Una alerta no siempre representa una amenaza real.

Puede tratarse de actividad legítima, una detección incorrecta, un comportamiento sospechoso o un incidente de seguridad.

Este módulo ayuda a evitar clasificaciones automáticas basadas únicamente en el nombre o la severidad original de la alerta.

### ¿Cómo está diseñado?

Como un motor de análisis inicial que organiza la información disponible.

Se centra en:

- Contexto de la detección.
- Identificación de entidades afectadas.
- Actividad sospechosa.
- Indicadores relevantes.
- Posible impacto.
- Clasificación inicial.
- Severidad y prioridad.
- Necesidad de investigación adicional.

### ¿Para qué sirve?

Para que el agente comprenda correctamente la alerta antes de comenzar una investigación más profunda.

---

## MÓDULO 03 — Falcon Investigation Playbook

**Archivo:** `falcon_investigation_playbook.md`

### ¿Qué hace?

Define la metodología general que debe seguir el agente durante una investigación en CrowdStrike Falcon.

Establece una secuencia lógica de trabajo para analizar la actividad sospechosa y recopilar información relevante.

### ¿Por qué es útil?

Una investigación desordenada puede dejar evidencias importantes sin revisar o generar conclusiones basadas en información incompleta.

Este módulo proporciona una metodología estructurada y repetible.

### ¿Cómo está diseñado?

Como un procedimiento de investigación dividido en diferentes fases:

- Comprensión de la detección.
- Identificación de entidades.
- Análisis de actividad relacionada.
- Investigación de procesos.
- Revisión de actividad de endpoint.
- Análisis de usuarios y red cuando resulte relevante.
- Correlación de eventos.
- Evaluación de resultados.
- Identificación de limitaciones.
- Elaboración de conclusiones.

### ¿Para qué sirve?

Para que las investigaciones sigan una metodología consistente y no dependan exclusivamente de respuestas improvisadas del agente.

---

## MÓDULO 04 — Falcon URL Driven Investigation

**Archivo:** `falcon_url_driven_investigation.md`

### ¿Qué hace?

Especializa el proceso de investigación cuando el usuario proporciona directamente una URL de un caso o detección generado en Falcon NG SIEM.

El agente debe utilizar la información disponible a partir de esa referencia como punto de partida de la investigación.

### ¿Por qué es útil?

El funcionamiento habitual del entorno consiste en proporcionar al agente una URL de una detección para que recupere su contexto y realice búsquedas relacionadas.

Este módulo adapta la metodología de investigación a ese flujo de trabajo concreto.

### ¿Cómo está diseñado?

Como un procedimiento específico basado en una URL:

1. Recibir la referencia del caso o detección.
2. Recuperar el contexto disponible.
3. Identificar las entidades relevantes.
4. Determinar qué información adicional sería útil.
5. Realizar las investigaciones que permitan las capacidades disponibles.
6. Correlacionar los resultados.
7. Identificar información pendiente.
8. Elaborar una conclusión sustentada en evidencias.

También establece que el agente debe diferenciar entre búsquedas ejecutadas, búsquedas sin resultados, capacidades no disponibles y áreas no investigadas.

### ¿Para qué sirve?

Para mejorar el flujo de trabajo real del SOC: proporcionar una URL y obtener una investigación estructurada, evitando que el agente se limite a resumir la detección inicial.

---

## MÓDULO 05 — Falcon Hunting Queries

**Archivo:** `falcon_hunting_queries.md`

### ¿Qué hace?

Define cómo debe plantear y organizar el agente las búsquedas de información relacionadas con una detección.

Su finalidad es mejorar el hunting, la correlación entre entidades y la identificación de actividad relacionada.

### ¿Por qué es útil?

Una detección aislada puede no mostrar todo el contexto de una amenaza.

Puede ser necesario investigar otros procesos, usuarios, endpoints, archivos, indicadores o conexiones de red para comprender qué ha sucedido.

Este módulo ayuda a ampliar la investigación de forma ordenada.

### ¿Cómo está diseñado?

Organiza las búsquedas según diferentes áreas:

- Procesos.
- Endpoints.
- Usuarios.
- Actividad de red.
- Archivos e indicadores.
- Relaciones temporales.
- Correlación entre entidades.

También define cómo registrar los resultados de la investigación.

Utiliza los siguientes estados:

| Estado | Significado |
|---|---|
| COMPLETED | Investigación ejecutada y resultados revisados |
| NO RESULTS | Búsqueda ejecutada sin resultados relevantes |
| UNAVAILABLE | Fuente o capacidad no disponible |
| NOT INVESTIGATED | Área no investigada |
| INCONCLUSIVE | Resultados insuficientes para llegar a una conclusión |

### ¿Para qué sirve?

Para mejorar la cobertura del hunting y evitar que el agente confunda la ausencia de resultados con la ausencia de actividad.

También permite conocer qué áreas se han investigado y cuáles siguen pendientes, siempre que el agente disponga de esa información.

---

## MÓDULO 06 — SOC Report Generator

**Archivo:** `soc_report_generator.md`

### ¿Qué hace?

Transforma los resultados obtenidos durante la investigación en un informe SOC estructurado, técnico y comprensible.

Su objetivo es convertir los datos recopilados en información útil para la toma de decisiones.

### ¿Por qué es útil?

Un análisis técnicamente correcto puede perder utilidad si los resultados se presentan de forma desordenada, incompleta o difícil de interpretar.

Este módulo estandariza la presentación de los resultados.

### ¿Cómo está diseñado?

Establece una estructura de informe con las siguientes secciones:

1. Executive Summary.
2. Incident Overview.
3. Affected Entities.
4. Process Analysis.
5. Evidence and Findings.
6. Investigation Coverage.
7. MITRE ATT&CK Mapping.
8. Threat Assessment.
9. Severity and Priority.
10. Recommended Actions.
11. Investigation Limitations.
12. Final Verdict.

Además, diferencia entre:

- Evidencias observadas.
- Información correlacionada.
- Inferencias.
- Información desconocida.

### ¿Para qué sirve?

Para obtener informes homogéneos que permitan a otros analistas comprender rápidamente qué ha sucedido, qué evidencias existen y qué acciones deben realizarse.

---

## MÓDULO 07 — SOC Quality Assurance

**Archivo:** `soc_quality_assurance.md`

### ¿Qué hace?

Actúa como una capa de control de calidad que revisa el resultado de la investigación antes de considerarlo finalizado.

Su función es detectar errores, contradicciones, omisiones y conclusiones que no estén suficientemente justificadas.

### ¿Por qué es útil?

El agente puede generar un informe aparentemente completo y, aun así, haber pasado por alto información importante o haber llegado a una conclusión incorrecta.

Este módulo introduce una revisión adicional para mejorar la fiabilidad del resultado.

### ¿Cómo está diseñado?

Como un proceso de validación que revisa:

- Calidad y relevancia de las evidencias.
- Completitud de la investigación.
- Coherencia de los procesos.
- Cronología de los eventos.
- Correlación entre entidades.
- Justificación del veredicto.
- Adecuación de la severidad.
- Validez de los mapeos MITRE ATT&CK.
- Calidad de las recomendaciones.
- Limitaciones de la investigación.

También incorpora una puntuación de calidad de 0 a 100 y una decisión final:

- APPROVED.
- APPROVED WITH OBSERVATIONS.
- REQUIRES IMPROVEMENT.
- REJECTED.

### ¿Para qué sirve?

Para detectar problemas antes de entregar el informe al analista y evitar que una conclusión aparentemente válida se acepte sin una revisión crítica.

---

## MÓDULO 08 — SOC Evaluation and Testing

**Archivo:** `soc_evaluation_and_testing.md`

### ¿Qué hace?

Permite medir el rendimiento del agente y comprobar si las instrucciones de IA-Zabiri producen una mejora real en la calidad de las investigaciones.

### ¿Por qué es útil?

No basta con añadir instrucciones y asumir que el agente funciona mejor.

Es necesario probarlo con diferentes escenarios y comparar sus resultados con los del agente original.

Este módulo permite convertir la mejora del agente en un proceso medible.

### ¿Cómo está diseñado?

Incluye escenarios de prueba como:

- Ejecución sospechosa de procesos.
- Actividad de PowerShell.
- Actividad de red sospechosa.
- Archivos potencialmente maliciosos.
- Posible abuso de credenciales.
- Correlación entre alertas.
- Falsos positivos.
- Telemetría incompleta.

También incorpora:

- Puntuaciones por categorías.
- Comparación entre versiones del agente.
- Registro de errores críticos.
- Pruebas de regresión.
- Resultados individuales.
- Evaluación final PASS / FAIL / INCONCLUSIVE.

### ¿Para qué sirve?

Para comprobar si IA-Zabiri mejora realmente la calidad del análisis, reduce errores y aumenta la fiabilidad de las conclusiones.

También permite identificar qué módulos necesitan mejoras.

---

# 4. Funcionamiento conjunto de IA-Zabiri

Los ocho módulos están diseñados para cubrir diferentes fases del trabajo de un analista SOC.

El flujo lógico de funcionamiento es el siguiente:

```text
              DETECCIÓN EN FALCON
                       |
                       v
             01. MASTER PROMPT
              Reglas generales
                       |
                       v
             02. ALERT TRIAGE
             Análisis inicial
                       |
                       v
          04. URL DRIVEN INVESTIGATION
          Contexto del caso o detección
                       |
                       v
          03. INVESTIGATION PLAYBOOK
            Metodología de análisis
                       |
                       v
          05. FALCON HUNTING QUERIES
             Hunting y correlación
                       |
                       v
            06. REPORT GENERATOR
              Informe SOC
                       |
                       v
           07. QUALITY ASSURANCE
             Control de calidad
                       |
                       v
          08. EVALUATION AND TESTING
            Medición y mejora
```

**Nota:** Este esquema representa la arquitectura lógica del proyecto, no una integración automática ni una garantía de ejecución secuencial. El orden y la disponibilidad real de cada módulo dependerán de cómo se proporcionen las instrucciones al agente personalizado.

---

# 5. Filosofía de diseño

IA-Zabiri se ha diseñado siguiendo varios principios fundamentales.

## 5.1 Modularidad

Cada archivo tiene una responsabilidad específica.

Esto permite modificar una parte del comportamiento sin tener que reescribir todo el proyecto.

## 5.2 Investigación basada en evidencias

Las conclusiones deben estar respaldadas por datos obtenidos durante la investigación.

El agente no debe inventar eventos, consultas ejecutadas, resultados ni indicadores.

## 5.3 Transparencia

El agente debe explicar qué áreas ha investigado, qué resultados ha obtenido y qué información no ha podido recuperar.

No debe presentar como investigado algo que no ha revisado.

## 5.4 Consistencia

Todas las investigaciones deben seguir criterios comunes de análisis, clasificación, severidad y presentación de resultados.

## 5.5 Control de calidad

El informe debe revisarse antes de considerarse fiable.

La calidad de una investigación no depende de la cantidad de texto generado, sino de la precisión y relevancia de sus evidencias.

## 5.6 Mejora continua

Las instrucciones deben evolucionar a partir de pruebas reales.

Los errores identificados deben servir para mejorar los módulos correspondientes.

---

# 6. Beneficios esperados

La implementación de IA-Zabiri pretende conseguir:

| Área | Beneficio esperado |
|---|---|
| Triage | Mejor comprensión y clasificación de alertas |
| Investigación | Metodología más ordenada y consistente |
| Hunting | Mayor cobertura de búsquedas relevantes |
| Correlación | Mejor identificación de relaciones entre eventos |
| Evidencias | Conclusiones mejor justificadas |
| Informes | Resultados más claros y homogéneos |
| Calidad | Detección de errores y omisiones |
| Evaluación | Medición objetiva del rendimiento |
| SOC | Mejor apoyo a la toma de decisiones |

Estos son objetivos del proyecto, no resultados de rendimiento ya demostrados.

Su efectividad deberá validarse mediante pruebas con detecciones reales y datos anonimizados.

---

# 7. Limitaciones y consideraciones técnicas

IA-Zabiri funciona como una capa de instrucciones y metodología para un agente existente.

Por tanto:

- No proporciona permisos adicionales en CrowdStrike Falcon.
- No garantiza acceso a fuentes de datos que el agente no tenga disponibles.
- No garantiza que todas las búsquedas propuestas puedan ejecutarse.
- No permite asumir que el agente muestra sus consultas internas.
- No sustituye la validación del analista SOC.
- No ejecuta acciones de contención por el mero hecho de recomendarlas.
- No garantiza que una investigación esté completa si faltan datos o telemetría.

La calidad final dependerá de las capacidades reales del agente, los permisos disponibles, los datos recuperados y la forma en que se incorporen los módulos a sus instrucciones.

---

# 8. Estrategia de implementación

La implementación de IA-Zabiri debe realizarse progresivamente.

### Fase 1 — Preparación

- Mantener los módulos organizados en el repositorio GitHub.
- Revisar que todos los archivos estén actualizados.
- Documentar la versión de cada módulo.

### Fase 2 — Integración

- Proporcionar los módulos al responsable del agente personalizado.
- Adaptar las instrucciones a las posibilidades de configuración del agente.
- Comprobar qué contenido puede recibir y utilizar realmente.

### Fase 3 — Pruebas

- Seleccionar detecciones representativas.
- Ejecutar el análisis con el agente original.
- Repetir el análisis con las instrucciones de IA-Zabiri.
- Comparar resultados bajo condiciones equivalentes.

### Fase 4 — Evaluación

- Aplicar el módulo de Quality Assurance.
- Utilizar el módulo de Evaluation and Testing.
- Identificar errores y diferencias.
- Documentar los resultados.

### Fase 5 — Mejora continua

- Corregir los módulos que presenten deficiencias.
- Repetir las pruebas.
- Mantener un historial de cambios.
- Conservar las versiones que demuestren mejores resultados.

---

# 9. Conclusión

IA-Zabiri es un proyecto modular diseñado para mejorar la calidad del trabajo de un agente SOC integrado en CrowdStrike Falcon Next-Gen SIEM.

Sus ocho módulos cubren el ciclo lógico de análisis de una detección: desde la comprensión inicial de la alerta hasta la investigación, el hunting, la generación del informe, el control de calidad y la evaluación del rendimiento.

La finalidad no es que el agente genere más información, sino que proporcione investigaciones más completas, precisas, transparentes y útiles para los analistas de seguridad.

**Principio fundamental de IA-Zabiri:**

> Cada conclusión debe estar respaldada por evidencias. Cada limitación debe ser reconocida. Cada recomendación debe tener una justificación. Y cada mejora debe poder evaluarse.
